//===- ScriptTests.cpp - linker script parsing and expression evaluation --===//

// Expected values and messages are lld's: unittests/script-compare.py checks
// the diagnostics against ld.lld, these tests pin what no link can show yet.

#include "InputFiles.h"
#include "LinkerScript.h"
#include "OutputSections.h"
#include "ScriptParser.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include <cstdio>
#include <unistd.h>

using namespace lld;

using namespace lld::elf;
using namespace llvm::ELF;

namespace {
int failures;
#define CHECK(...)                                                             \
  do {                                                                         \
    if (!(__VA_ARGS__)) {                                                      \
      fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,         \
              #__VA_ARGS__);                                                   \
      ++failures;                                                              \
    }                                                                          \
  } while (0)

std::string toHex(const std::array<uint8_t, 4> &a) {
  char buf[9];
  snprintf(buf, sizeof(buf), "%02x%02x%02x%02x", a[0], a[1], a[2], a[3]);
  return buf;
}

// The layout an expression sees in these tests: dot is 0x1003, and a desc
// with an output section answers with that section's fields.
struct TestContext final : ExprContext {
  using ExprContext::ExprContext;
  uint64_t dot = 0x1003;
  // The start anchor of the output section being laid out, if any.
  InputSection *cur = nullptr;

  uint64_t getDot() override { return dot; }
  ExprValue getSymbolValue(StringRef name, StringRef loc) override {
    if (name != ".")
      return getDefinedValue(name, loc);
    if (cur)
      return {cur, false, dot - cur->parent->addr, loc};
    return {nullptr, false, dot, loc};
  }
  ExprValue getAddr(const OutputSectionDesc &osd, StringRef loc) override {
    return {osd.osec ? osd.osec->anchor(false) : nullptr, false, 0, loc};
  }
  uint64_t getLMA(const OutputSectionDesc &osd) override {
    return osd.osec ? osd.osec->addr + 0x100000 : 0;
  }
  uint64_t getSize(const OutputSectionDesc &osd) override {
    return osd.osec ? osd.osec->size() : 0;
  }
  uint64_t getAlignment(const OutputSectionDesc &osd) override {
    return osd.osec ? osd.osec->addralign : 1;
  }
  uint64_t getHeaderSize() override { return 0x238; }
};

// One parse in a fresh context, with what it printed to stderr.
struct Parse {
  Ctx &ctx;
  LinkerScript &script;
  std::string err;
  TestContext ec;

  enum Kind { Script, Defsym };

  explicit Parse(StringRef text, Kind kind = Script)
      : ctx(*new (calloc(1, sizeof(Ctx))) Ctx), script(*new LinkerScript(ctx)),
        ec(ctx) {
    setErrorHandler(&ctx.e);
    ctx.e.exitEarly = false;
    ctx.e.logName = "ld.lld";
    ctx.script = &script;
    ctx.symtab = std::make_unique<SymbolTable>(ctx);
    ctx.symtab->init(64);
    ctx.arg.versionDefinitions.resize(2);
    ctx.arg.maxPageSize = 0x10000;
    script.parseOnly = true;
    more(text, kind);
  }

  // Reads another buffer into the same link, as a second -T or --defsym does.
  void more(StringRef text, Kind kind = Script) {
    StringRef buf = ctx.saver.save(text);
    capture([&] {
      if (kind == Script)
        readLinkerScript(ctx, MemoryBufferRef(buf, "a.lds"));
      else
        readDefsym(ctx, MemoryBufferRef(buf, "--defsym"));
    });
  }

  // Runs fn with stderr captured into err.
  template <class F> void capture(F fn) {
    fflush(stderr);
    int saved = dup(2);
    FILE *tmp = tmpfile();
    dup2(fileno(tmp), 2);
    fn();
    ctx.e.flushStreams();
    dup2(saved, 2);
    close(saved);
    long n = ftell(tmp);
    rewind(tmp);
    size_t old = err.size();
    err.resize(old + n);
    if (fread(err.data() + old, 1, n, tmp) != size_t(n))
      err.resize(old);
    fclose(tmp);
  }

  template <class T> T *command(size_t i) {
    return i < script.sectionCommands.size()
               ? dyn_cast<T>(script.sectionCommands[i])
               : nullptr;
  }

  // The value of the last top-level assignment.
  ExprValue value() {
    ExprValue v = 0;
    capture([&] {
      v = cast<SymbolAssignment>(script.sectionCommands.back())->expression(ec);
    });
    return v;
  }

  void define(StringRef name, InputSection *sec, uint64_t value,
              uint8_t type = STT_NOTYPE) {
    ctx.symtab->insert(name)->resolve(
        ctx, Defined{nullptr, STB_GLOBAL, STV_DEFAULT, type, value, 0, sec});
  }
};

// The value of a --defsym right-hand side, which must parse without an error.
uint64_t eval(const char *expr, int line) {
  Parse p(std::string("x=") + expr, Parse::Defsym);
  uint64_t v = p.value().getValue();
  if (!p.err.empty()) {
    fprintf(stderr, "%s:%d: `%s`: %s", __FILE__, line, expr, p.err.c_str());
    ++failures;
  }
  return v;
}
#define EVAL(expr) eval(expr, __LINE__)

// What a --defsym right-hand side prints: lld's message without the prefix.
std::string evalError(StringRef expr) {
  Parse p("x=" + expr.str(), Parse::Defsym);
  if (p.ctx.e.errorCount == 0)
    p.value();
  StringRef e = p.err;
  e.consume_front("ld.lld: error: --defsym:1: ");
  return e.substr(0, e.find('\n')).str();
}

void testNumbers() {
  CHECK(EVAL("0") == 0);
  CHECK(EVAL("42") == 42);
  // A leading 0 is not octal.
  CHECK(EVAL("010") == 10);
  CHECK(EVAL("0x10") == 16);
  CHECK(EVAL("0X1f") == 31);
  CHECK(EVAL("10h") == 16);
  CHECK(EVAL("0aH") == 10);
  // H wins over a symbol name made of hex digits.
  CHECK(EVAL("ffh") == 255);
  CHECK(EVAL("1K") == 1024);
  CHECK(EVAL("3k") == 3072);
  CHECK(EVAL("2M") == 2 << 20);
  CHECK(EVAL("2m") == 2 << 20);
  CHECK(EVAL("0xffffffffffffffff") == UINT64_MAX);
  CHECK(EVAL("18446744073709551615") == UINT64_MAX);
  // The K and M products wrap.
  CHECK(EVAL("18014398509481985K") == 1024);

  CHECK(evalError("0x") == "malformed number: 0x");
  CHECK(evalError("0x10000000000000000") ==
        "malformed number: 0x10000000000000000");
  CHECK(evalError("18446744073709551616") ==
        "malformed number: 18446744073709551616");
  // 0x and a suffix do not combine, and neither do two suffixes.
  CHECK(evalError("0x1K") == "malformed number: 0x1K");
  CHECK(evalError("0x1gh") == "malformed number: 0x1gh");
  CHECK(evalError("1KK") == "malformed number: 1KK");
  CHECK(evalError("1G") == "malformed number: 1G");
  CHECK(evalError("0b101") == "malformed number: 0b101");
  CHECK(evalError("1e3") == "malformed number: 1e3");
  CHECK(evalError("12gh") == "malformed number: 12gh");
  // A suffix alone is a symbol name.
  CHECK(evalError("K") == "symbol not found: K");
  CHECK(evalError("H") == "symbol not found: H");
  CHECK(evalError("\"1x\"") == "symbol not found: 1x");
}

void testPrecedence() {
  CHECK(EVAL("1+2*3") == 7);
  CHECK(EVAL("(1+2)*3") == 9);
  CHECK(EVAL("2*3+4*5") == 26);
  CHECK(EVAL("10-3-2") == 5);
  CHECK(EVAL("100/10/5") == 2);
  CHECK(EVAL("7%4*2") == 6);
  CHECK(EVAL("1<<2+1") == 8);
  CHECK(EVAL("256>>2<<1") == 128);
  CHECK(EVAL("1<<2<3") == 0);
  CHECK(EVAL("1<2<<1") == 1);
  CHECK(EVAL("3==3<4") == 0);
  CHECK(EVAL("4&4==4") == 0);
  CHECK(EVAL("1^3&2") == 3);
  CHECK(EVAL("1|1^1") == 1);
  CHECK(EVAL("1||0&&0") == 1);
  CHECK(EVAL("0&&0||1") == 1);
  CHECK(EVAL("2|4&&0") == 0);
  CHECK(EVAL("3<=3") == 1);
  CHECK(EVAL("3>=4") == 0);
  CHECK(EVAL("3!=4") == 1);
  CHECK(EVAL("1?2:3") == 2);
  CHECK(EVAL("0?2:3") == 3);
  CHECK(EVAL("0?2:0?3:4") == 4);
  CHECK(EVAL("0||1?2:3") == 2);
  CHECK(EVAL("1+1?10:20") == 10);
  CHECK(EVAL("0?1:2+3") == 5);

  // A unary operator applies to the next primary only.
  CHECK(EVAL("-2*3") == uint64_t(-6));
  CHECK(EVAL("2*-3") == uint64_t(-6));
  CHECK(EVAL("~1+1") == UINT64_MAX);
  CHECK(EVAL("!0+1") == 2);
  CHECK(EVAL("!5") == 0);
  CHECK(EVAL("- -1") == 1);
  CHECK(EVAL("+5") == 5);
  CHECK(EVAL("1 - -1") == 2);
  CHECK(EVAL("1- 1") == 0);

  // Shift counts are taken modulo 64.
  CHECK(EVAL("1<<64") == 1);
  CHECK(EVAL("1<<65") == 2);
  CHECK(EVAL("0x8000000000000000>>63") == 1);

  CHECK(evalError("1/0") == "division by zero");
  CHECK(evalError("1%0") == "modulo by zero");
  CHECK(evalError("1/(2-2)+3") == "division by zero");
  // Only the taken side of ?:, || and && is evaluated.
  CHECK(EVAL("1?2:1/0") == 2);
  CHECK(EVAL("1||1/0") == 1);
  CHECK(EVAL("0&&1/0") == 0);
  // The divisor is evaluated first.
  CHECK(evalError("a/b") == "symbol not found: b");
  CHECK(evalError("a+b") == "symbol not found: a");
  CHECK(evalError("MAX(a,b)") == "symbol not found: a");

  CHECK(evalError("1+") == "malformed number: ");
  CHECK(evalError("(1") == "unexpected EOF");
  CHECK(evalError("1)") == "EOF expected, but got )");
  CHECK(evalError("1?2") == "unexpected EOF");
  CHECK(evalError("a-b") == "symbol not found: a");
  CHECK(evalError("a,b") == "EOF expected, but got ,");
}

void testBuiltins() {
  CHECK(EVAL("ABSOLUTE(5)") == 5);
  CHECK(EVAL("ALIGN(0x1001, 0x1000)") == 0x2000);
  CHECK(EVAL("ALIGN(0x1000, 0x1000)") == 0x1000);
  CHECK(EVAL("ALIGN(7, 0)") == 7);
  CHECK(EVAL("ALIGN(8)") == 0x1008);
  CHECK(EVAL("ALIGN(0)") == 0x1003);
  CHECK(evalError("ALIGN(5, 3)") == "alignment must be power of 2");
  CHECK(evalError("ALIGN(3)") == "alignment must be power of 2");
  CHECK(EVAL("MAX(1, 2)") == 2);
  CHECK(EVAL("MIN(1, 2)") == 1);
  CHECK(EVAL("MIN(0-1, 2)") == 2);
  CHECK(EVAL("LOG2CEIL(0)") == 0);
  CHECK(EVAL("LOG2CEIL(1)") == 0);
  CHECK(EVAL("LOG2CEIL(2)") == 1);
  CHECK(EVAL("LOG2CEIL(3)") == 2);
  CHECK(EVAL("LOG2CEIL(4)") == 2);
  CHECK(EVAL("LOG2CEIL(0x8000000000000000)") == 63);
  CHECK(EVAL("LOG2CEIL(0x8000000000000001)") == 64);
  CHECK(EVAL("CONSTANT(MAXPAGESIZE)") == 0x10000);
  CHECK(evalError("CONSTANT(COMMONPAGESIZE)") ==
        "unable to calculate page size");
  CHECK(evalError("CONSTANT(FOO)") == "unknown constant: FOO");
  CHECK(EVAL("SEGMENT_START(\"text-segment\", 0x400000) + 1") == 0x400001);
  CHECK(EVAL("SIZEOF_HEADERS") == 0x238);
  CHECK(EVAL("DATA_SEGMENT_ALIGN(0x1000, 0x1000)") == 0x2000);
  CHECK(EVAL("DATA_SEGMENT_ALIGN(0, 0)") == 0x1003);
  CHECK(EVAL("DATA_SEGMENT_END(.)") == 0x1003);
  CHECK(EVAL("DATA_SEGMENT_RELRO_END(0, .)") == 0x10000);
  CHECK(EVAL(".") == 0x1003);
  CHECK(EVAL(". + 1") == 0x1004);
  CHECK(EVAL("DEFINED(nope)") == 0);
  // A name that is never described has no section: all zero, alignment 1.
  CHECK(EVAL("ADDR(.text) + SIZEOF(.text) + LOADADDR(.text)") == 0);
  CHECK(EVAL("ALIGNOF(.text)") == 1);
  CHECK(evalError("LENGTH(ram)") == "memory region not defined: ram");
  CHECK(evalError("ORIGIN(ram)") == "memory region not defined: ram");

  // ASSERT evaluates to dot and records its message for the end of layout.
  Parse p("x = ASSERT(1 > 2, \"too big\") + ASSERT(1, ok)", Parse::Defsym);
  CHECK(p.err.empty());
  CHECK(p.value().getValue() == 0x2006);
  CHECK(p.script.recordedErrors.size() == 1 &&
        p.script.recordedErrors[0] == "too big");

  // DEFINED is true for a symbol defined outside the script, and for one a
  // script defines only if that assignment comes first.
  Parse d("a = DEFINED(obj); b = 1; c = DEFINED(b); d = DEFINED(e); e = 2;");
  d.define("obj", nullptr, 1);
  d.define("b", nullptr, 1);
  d.define("e", nullptr, 2);
  d.script.scriptSymOrder[d.ctx.symtab->find("b")] =
      d.command<SymbolAssignment>(1)->symOrder;
  d.script.scriptSymOrder[d.ctx.symtab->find("e")] =
      d.command<SymbolAssignment>(4)->symOrder;
  CHECK(d.command<SymbolAssignment>(0)->expression(d.ec).getValue() == 1);
  CHECK(d.command<SymbolAssignment>(2)->expression(d.ec).getValue() == 1);
  CHECK(d.command<SymbolAssignment>(3)->expression(d.ec).getValue() == 0);
}

// Values relative to a section: lld's add, sub and bitwise rules.
void testSectionRelative() {
  Parse p("s = sym; a = sym + 4; b = 4 + sym; c = sym - other; d = sym - 1;"
          "e = sym & 0xff0; f = ABSOLUTE(sym) + 1; g = sym + other;"
          "h = ALIGN(sym, 0x100); i = sym * 2; j = ADDR(.text) + 8;"
          "k = SIZEOF(.text); l = ALIGNOF(.text); m = LOADADDR(.text);"
          "n = . + 1; o = func; q = 1 ? func : 0; r = ABSOLUTE(sym) + other;");
  CHECK(p.err.empty());
  OutputSection text(p.ctx, ".text", SHT_PROGBITS, 0);
  text.addr = 0x10000;
  text.setSize(0x40);
  text.addralign = 16;
  p.script.getOrCreateOutputSection(".text")->osec = &text;
  // An input section at offset 0x20 of .text, and symbols in it.
  InputSection isec(nullptr, "", 0, 0, 1, 0, 0, InputSection::Regular);
  isec.parent = &text;
  isec.outSecOff = 0x20;
  p.define("sym", &isec, 0x123);
  p.define("other", text.anchor(false), 3);
  p.define("func", &isec, 0, STT_FUNC);
  p.ec.cur = text.anchor(false);
  p.ec.dot = 0x10030;

  auto v = [&](size_t i) {
    return p.command<SymbolAssignment>(i)->expression(p.ec);
  };
  CHECK(v(0).sec == &isec && v(0).val == 0x123 && v(0).getValue() == 0x10143);
  CHECK(v(1).sec == &isec && v(1).val == 0x127);
  CHECK(v(2).sec == &isec && v(2).val == 0x127);
  CHECK(v(3).isAbsolute() && v(3).getValue() == 0x140);
  CHECK(v(4).sec == &isec && v(4).val == 0x122);
  CHECK(v(5).sec == &isec && v(5).getValue() == 0x140);
  CHECK(v(6).sec == &isec && v(6).forceAbsolute && v(6).getValue() == 0x10144);
  CHECK(p.script.recordedErrors.empty());
  v(7);
  CHECK(p.script.recordedErrors.size() == 1 &&
        p.script.recordedErrors[0] ==
            "a.lds:1: at least one side of the expression must be absolute");
  CHECK(v(8).sec == &isec && v(8).alignment == 0x100 &&
        v(8).getValue() == 0x10200);
  CHECK(v(9).isAbsolute() && v(9).getValue() == 0x20286);
  CHECK(v(10).sec == text.anchor(false) && v(10).getValue() == 0x10008);
  CHECK(v(11).getValue() == 0x40);
  CHECK(v(12).getValue() == 16);
  CHECK(v(13).getValue() == 0x110000);
  CHECK(v(14).sec == text.anchor(false) && v(14).val == 0x31);
  // The symbol's type survives a plain reference and ?:, not an operation.
  CHECK(v(15).type == STT_FUNC && v(16).type == STT_FUNC);
  CHECK(v(1).type == STT_NOTYPE);
  // ABSOLUTE() makes its operand the absolute side of a sum.
  size_t numErrors = p.script.recordedErrors.size();
  CHECK(v(17).sec == text.anchor(false) && v(17).val == 0x10146 &&
        p.script.recordedErrors.size() == numErrors);
}

void testCompound() {
  Parse p("x = 12; x += 3; x -= 2; x *= 3; x /= 5; x <<= 2; x >>= 1; x &= 6;"
          "x |= 9; x ^= 5; x /= 0; x += y;");
  CHECK(p.err.empty());
  p.define("x", nullptr, 12);
  const uint64_t expected[] = {12, 15, 10, 36, 2, 48, 6, 4, 13, 9};
  for (size_t i = 0; i != std::size(expected); ++i)
    CHECK(p.command<SymbolAssignment>(i)->expression(p.ec).getValue() ==
          expected[i]);
  p.capture([&] { p.command<SymbolAssignment>(10)->expression(p.ec); });
  CHECK(p.err == "ld.lld: error: a.lds:1: division by zero\n");
  CHECK(p.command<SymbolAssignment>(11)->symOrder == 12);

  // The left side is read before the right side.
  Parse q("a += b;");
  q.value();
  CHECK(q.err == "ld.lld: error: a.lds:1: symbol not found: a\n"
                 "ld.lld: error: a.lds:1: symbol not found: b\n");
}

void testSections() {
  Parse p(R"(
SECTIONS {
  . = 0x10000;
  .text 0x20000 (NOLOAD) : AT(0x30000) ALIGN(16) SUBALIGN(4) ONLY_IF_RO {
    start = . + bias;
    *(.text EXCLUDE_FILE(a.o "b*.o") .text.* .gnu.linkonce.t.*)
    KEEP(*crtbegin.o(SORT_BY_NAME(SORT_BY_ALIGNMENT(.ctors .ctors.*)) .init))
    INPUT_SECTION_FLAGS(SHF_ALLOC & !SHF_WRITE & 0x4) lib.a:(SORT_NONE(.x))
    :solo.o(REVERSE(SORT_BY_INIT_PRIORITY(.init_array.*)))
    whole.o
    BYTE(1) SHORT(2)   LONG( 3 + 4 )  QUAD(. )
    CONSTRUCTORS SORT(CONSTRUCTORS) ;
    FILL(0x11223344)
    . = ALIGN(8);
    PROVIDE_HIDDEN(end = . + extra);
  } >ram :ph1 :ph2 =0x90,
  .data (TYPE=SHT_NOTE) : { *(.data) } >ram AT>rom :ph3
  .info 0 (INFO) : { *(.info) }
  .t (TYPE = 0x70000001 + 1) : ONLY_IF_RW { } =(1+2)
  "quoted name" : { "quoted file"(.a) }
  /DISCARD/ : { *(.comment) }
  HIDDEN(h = ADDR(.later) + SIZEOF(.text));
  ASSERT(h, "message")
}
)");
  CHECK(p.err.empty());
  CHECK(p.script.hasSectionsCommand);
  CHECK(p.script.sectionCommands.size() == 9);
  auto *dot = p.command<SymbolAssignment>(0);
  CHECK(dot && dot->name == "." && dot->symOrder == 1 &&
        dot->location == "a.lds:3" && dot->commandString == ". = 0x10000");

  auto *text = p.command<OutputSectionDesc>(1);
  CHECK(text && text->name == ".text" && text->location == "a.lds:4");
  CHECK(text->type == SHT_NOBITS && text->typeIsSet && !text->nonAlloc);
  CHECK(text->addrExpr(p.ec).getValue() == 0x20000);
  CHECK(text->lmaExpr(p.ec).getValue() == 0x30000);
  CHECK(text->alignExpr(p.ec).getValue() == 16);
  CHECK(text->subalignExpr(p.ec).getValue() == 4);
  CHECK(text->constraint == ConstraintKind::ReadOnly);
  CHECK(text->memoryRegionName == "ram" && text->lmaRegionName.empty());
  CHECK(text->phdrs.size == 2 && text->phdrs[0] == "ph1" &&
        text->phdrs[1] == "ph2");
  // FILL() and =fill are the same field: the later one wins.
  CHECK(text->filler && toHex(*text->filler) == "00000090");
  CHECK(text->commands.size == 12);
  auto cmd = [&](size_t i) { return text->commands[i]; };

  auto *start = dyn_cast<SymbolAssignment>(cmd(0));
  CHECK(start && start->name == "start" && !start->provide);
  CHECK(text->expressionsUseSymbols && !text->usedInExpression);

  // `.text` in any file; `.text.*` and `.gnu.linkonce.t.*` outside a.o, b*.o.
  auto *isd = dyn_cast<InputSectionDescription>(cmd(1));
  CHECK(isd && isd->filePattern == "*" && isd->filePat.isTrivialMatchAll());
  CHECK(isd->sectionPatterns.size() == 2);
  const SectionPattern &all = isd->sectionPatterns[0];
  CHECK(all.sectionPat.match(".text") && !all.sectionPat.match(".text.a") &&
        all.excludedFilePat.empty());
  const SectionPattern &excl = isd->sectionPatterns[1];
  CHECK(excl.sectionPat.match(".text.a") &&
        excl.sectionPat.match(".gnu.linkonce.t.f") &&
        !excl.sectionPat.match(".text"));
  // A quoted file pattern is literal; a section pattern loses its quotes.
  CHECK(excl.excludedFilePat.match("a.o") &&
        excl.excludedFilePat.match("b*.o") &&
        !excl.excludedFilePat.match("b1.o"));
  CHECK(excl.sectionNames.size() == 2 && excl.excludedFiles.size() == 2 &&
        excl.excludedFiles[1] == "\"b*.o\"");

  auto *keep = dyn_cast<InputSectionDescription>(cmd(2));
  CHECK(keep && keep->filePat.match("x/crtbegin.o") &&
        keep->sectionPatterns.size() == 2);
  CHECK(p.script.keptSections.size() == 1 && p.script.keptSections[0] == keep);
  CHECK(keep->sectionPatterns[0].sortOuter == SortSectionPolicy::Name &&
        keep->sectionPatterns[0].sortInner == SortSectionPolicy::Alignment &&
        keep->sectionPatterns[0].sectionPat.match(".ctors.1"));
  CHECK(keep->sectionPatterns[1].sortOuter == SortSectionPolicy::Default &&
        keep->sectionPatterns[1].sectionPat.match(".init"));

  auto *flags = dyn_cast<InputSectionDescription>(cmd(3));
  CHECK(flags && flags->withFlags == (SHF_ALLOC | 4) &&
        flags->withoutFlags == SHF_WRITE);
  CHECK(flags->matchType == InputSectionDescription::MatchType::WholeArchive &&
        flags->filePat.match("lib.a") && !flags->filePat.match("lib.a:"));
  CHECK(flags->sectionPatterns[0].sortOuter == SortSectionPolicy::None);

  auto *solo = dyn_cast<InputSectionDescription>(cmd(4));
  CHECK(solo &&
        solo->matchType ==
            InputSectionDescription::MatchType::ArchivesExcluded &&
        solo->filePat.match("solo.o"));
  CHECK(solo->sectionPatterns[0].sortOuter == SortSectionPolicy::Reverse &&
        solo->sectionPatterns[0].sortInner == SortSectionPolicy::Priority);

  // A file name alone takes every section of the file.
  auto *whole = dyn_cast<InputSectionDescription>(cmd(5));
  CHECK(whole && whole->filePat.match("whole.o") &&
        whole->sectionPatterns.size() == 1 &&
        whole->sectionPatterns[0].sectionPat.match(".anything"));

  const unsigned sizes[] = {1, 2, 4, 8};
  const char *const strings[] = {"BYTE(1)", "SHORT(2)", "LONG( 3 + 4 )",
                                 "QUAD(. )"};
  for (size_t i = 0; i != 4; ++i) {
    auto *data = dyn_cast<ByteCommand>(cmd(6 + i));
    CHECK(data && data->size == sizes[i] && data->commandString == strings[i]);
  }
  CHECK(cast<ByteCommand>(cmd(8))->expression(p.ec).getValue() == 7);

  auto *align = dyn_cast<SymbolAssignment>(cmd(10));
  CHECK(align && align->name == "." && align->commandString == ". = ALIGN(8)");
  auto *end = dyn_cast<SymbolAssignment>(cmd(11));
  CHECK(end && end->name == "end" && end->provide && end->hidden &&
        end->commandString == "PROVIDE_HIDDEN(end = . + extra)");
  // A PROVIDE's references are kept apart until the symbol is provided.
  CHECK(p.script.provideMap.size() == 1 &&
        p.script.provideMap["end"] == SmallVector<StringRef, 0>{"extra"});

  auto *data = p.command<OutputSectionDesc>(2);
  CHECK(data && data->type == SHT_NOTE && data->typeIsSet && !data->addrExpr &&
        data->phdrs.size == 1 && !data->filler && !data->expressionsUseSymbols);
  CHECK(data->memoryRegionName == "ram" && data->lmaRegionName == "rom");
  auto *info = p.command<OutputSectionDesc>(3);
  CHECK(info && info->nonAlloc && !info->typeIsSet &&
        info->addrExpr(p.ec).getValue() == 0);
  auto *t = p.command<OutputSectionDesc>(4);
  CHECK(t && t->type == 0x70000002 && t->typeIsSet &&
        t->constraint == ConstraintKind::ReadWrite &&
        toHex(*t->filler) == "00000003");
  auto *quoted = p.command<OutputSectionDesc>(5);
  CHECK(quoted && quoted->name == "quoted name");
  auto *quotedFile = cast<InputSectionDescription>(quoted->commands[0]);
  CHECK(quotedFile->filePat.match("quoted file"));
  CHECK(p.command<OutputSectionDesc>(6)->name == "/DISCARD/");

  // ADDR() of a section described nowhere: a desc without a location.
  auto *h = p.command<SymbolAssignment>(7);
  CHECK(h && h->hidden && !h->provide && h->symOrder == 5);
  OutputSectionDesc *later = p.script.getOrCreateOutputSection(".later");
  CHECK(later->location.empty() && later->usedInExpression);
  CHECK(p.script.getOrCreateOutputSection(".text") == text);
  p.script.errorOnMissingSection = true;
  h->expression(p.ec);
  CHECK(p.script.recordedErrors.size() == 1 &&
        p.script.recordedErrors[0] == "a.lds:22: undefined section .later");

  auto *assert = p.command<SymbolAssignment>(8);
  CHECK(assert && assert->name == "." && assert->symOrder == 0 &&
        assert->expression.node->kind == ExprNode::Assert);
  CHECK(p.script.referencedSymbols == (SmallVector<StringRef, 0>{"bias", "h"}));
}

void testRelroAndInsert() {
  // Sections between DATA_SEGMENT_ALIGN and DATA_SEGMENT_RELRO_END are relro.
  Parse p("SECTIONS { .a : {} . = DATA_SEGMENT_ALIGN(4096, 4096); .b : {}"
          " . = DATA_SEGMENT_RELRO_END(0, .); .c : {} }");
  CHECK(!p.command<OutputSectionDesc>(0)->relro);
  CHECK(p.command<OutputSectionDesc>(2)->relro);
  CHECK(!p.command<OutputSectionDesc>(4)->relro);
  CHECK(!p.command<SymbolAssignment>(1)->dataSegmentRelroEnd);
  CHECK(p.command<SymbolAssignment>(3)->dataSegmentRelroEnd);
  CHECK(p.script.seenDataAlign && p.script.seenRelroEnd);

  // Without DATA_SEGMENT_RELRO_END nothing is.
  Parse q("SECTIONS { . = DATA_SEGMENT_ALIGN(4096, 4096); .b : {} }");
  CHECK(!q.command<OutputSectionDesc>(1)->relro);

  Parse i("SECTIONS { .x : {} y = 1; .z : {} } INSERT AFTER .text;"
          "SECTIONS { .w : {} } INSERT BEFORE \".data\";"
          "OVERWRITE_SECTIONS { .text : { *(.text) } }");
  CHECK(i.err.empty() && !i.script.hasSectionsCommand);
  CHECK(i.script.sectionCommands.size() == 4);
  CHECK(i.script.insertCommands.size() == 2);
  const InsertCommand &after = i.script.insertCommands[0];
  CHECK(after.isAfter && after.where == ".text" && after.names.size() == 2 &&
        after.names[0] == ".x" && after.names[1] == ".z");
  CHECK(!i.script.insertCommands[1].isAfter &&
        i.script.insertCommands[1].where == ".data");
  CHECK(i.script.overwriteSections.size() == 1 &&
        i.script.overwriteSections[0]->name == ".text");
}

void testOverlayAndClasses() {
  Parse p("SECTIONS { OVERLAY 0x1000 : NOCROSSREFS AT(0x4000) {"
          " .o1 { *(.a) } .o2 { *(.b) } :ph .o3 { } } >ram }");
  CHECK(p.err.empty() && p.script.sectionCommands.size() == 4);
  OutputSection o1(p.ctx, ".o1", SHT_PROGBITS, 0), o2(p.ctx, ".o2", 0, 0);
  o1.addr = o2.addr = 0x1000;
  o1.setSize(0x10);
  o2.setSize(0x30);
  auto *d1 = p.command<OutputSectionDesc>(0);
  auto *d2 = p.command<OutputSectionDesc>(1);
  auto *d3 = p.command<OutputSectionDesc>(2);
  d1->osec = &o1;
  d2->osec = &o2;
  CHECK(d1->inOverlay && d1->firstInOverlay && d1->usedInExpression);
  CHECK(d2->inOverlay && !d2->firstInOverlay && !d2->usedInExpression);
  CHECK(d1->memoryRegionName == "ram" && d3->memoryRegionName == "ram");
  CHECK(d2->phdrs.size == 1);
  // Every member starts at the first one's address; LMAs are consecutive.
  CHECK(d1->addrExpr(p.ec).getValue() == 0x1000);
  ExprValue addr2 = d2->addrExpr(p.ec);
  CHECK(addr2.sec == o1.anchor(false) && addr2.getValue() == 0x1000);
  CHECK(d1->lmaExpr(p.ec).getValue() == 0x4000);
  CHECK(d2->lmaExpr(p.ec).getValue() == 0x101010);
  CHECK(d3->lmaExpr(p.ec).getValue() == 0x101030);
  // Dot ends up past the largest member.
  auto *moveDot = p.command<SymbolAssignment>(3);
  CHECK(moveDot->name == "." && moveDot->expression(p.ec).getValue() == 0x1030);
  CHECK(p.script.noCrossRefs.size() == 1 &&
        p.script.noCrossRefs[0].outputSections.size == 3 &&
        !p.script.noCrossRefs[0].toFirst);

  Parse c("SECTIONS { CLASS(c1) { *(.x) KEEP(a.o(.y)) }"
          " .out : { CLASS(c1) KEEP(INPUT_SECTION_FLAGS(SHF_TLS) CLASS(c1)) }"
          " }");
  CHECK(c.err.empty());
  auto *desc = c.command<SectionClassDesc>(0);
  CHECK(desc && desc->sc.name == "c1" && desc->sc.commands.size == 2);
  CHECK(c.script.sectionClasses.lookup("c1") == desc);
  auto *out = c.command<OutputSectionDesc>(1);
  auto *ref = cast<InputSectionDescription>(out->commands[0]);
  auto *kept = cast<InputSectionDescription>(out->commands[1]);
  CHECK(ref->classRef == "c1" && ref->sectionPatterns.empty());
  CHECK(kept->classRef == "c1" && kept->withFlags == SHF_TLS);
  CHECK(c.script.keptSections.size() == 2);
}

void testMemoryAndPhdrs() {
  Parse p("MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 4K\n"
          " rom (rx!w) : org = ORIGIN(ram) + LENGTH(ram), len = 2 * LENGTH(ram)"
          " noattr : o = 1, l = 2\n flash (!r) : o = 3, l = 4 }\n"
          "REGION_ALIAS(\"alias\", rom)\n"
          "SECTIONS { .text : { *(.text) } > alias }\n"
          "x = LENGTH(alias);");
  CHECK(p.err.empty() && p.script.memoryRegions.size() == 5);
  MemoryRegion *ram = p.script.memoryRegions["ram"];
  CHECK(ram->name == "ram" && ram->getOrigin(p.ec) == 0x1000 &&
        ram->getLength(p.ec) == 0x1000);
  // r is "not writable"; flags after ! exclude.
  CHECK(ram->flags == (SHF_WRITE | SHF_EXECINSTR) &&
        ram->invFlags == SHF_WRITE && ram->negFlags == 0 &&
        ram->negInvFlags == 0);
  MemoryRegion *rom = p.script.memoryRegions["rom"];
  CHECK(rom->getOrigin(p.ec) == 0x2000 && rom->getLength(p.ec) == 0x2000);
  CHECK(rom->flags == SHF_EXECINSTR && rom->invFlags == SHF_WRITE &&
        rom->negFlags == SHF_WRITE && rom->negInvFlags == 0);
  CHECK(rom->compatibleWith(SHF_ALLOC | SHF_EXECINSTR) &&
        !rom->compatibleWith(SHF_ALLOC | SHF_WRITE));
  MemoryRegion *flash = p.script.memoryRegions["flash"];
  CHECK(flash->flags == 0 && flash->invFlags == 0 && flash->negFlags == 0 &&
        flash->negInvFlags == SHF_WRITE);
  CHECK(p.script.memoryRegions["alias"] == rom);
  CHECK(p.value().getValue() == 0x2000);

  Parse h("PHDRS { headers PT_PHDR PHDRS; text PT_LOAD FILEHDR PHDRS FLAGS(5)"
          " AT(0x1000); data 0x6474e552 FLAGS(4 | 2); note PT_NOTE; }");
  CHECK(h.err.empty() && h.script.phdrsCommands.size() == 4);
  const PhdrsCommand &text = h.script.phdrsCommands[1];
  CHECK(text.name == "text" && text.type == PT_LOAD && text.hasFilehdr &&
        text.hasPhdrs && text.flags == 5u &&
        text.lmaExpr(h.ec).getValue() == 0x1000);
  CHECK(h.script.phdrsCommands[0].type == PT_PHDR &&
        !h.script.phdrsCommands[0].flags && !h.script.phdrsCommands[0].lmaExpr);
  CHECK(h.script.phdrsCommands[2].type == PT_GNU_RELRO &&
        h.script.phdrsCommands[2].flags == 6u);
  // Only a PT_INTERP among the PHDRS keeps .interp.
  CHECK(!h.script.needsInterpSection());
  CHECK(Parse("PHDRS { i PT_INTERP; }").script.needsInterpSection());
  CHECK(Parse("x = 1;").script.needsInterpSection());

  Parse n("NOCROSSREFS(.a .b \".c\") NOCROSSREFS_TO(.d .e) NOCROSSREFS(.f)");
  CHECK(
      n.err ==
      "ld.lld: warning: a.lds:1: ignored with fewer than 2 output sections\n");
  CHECK(n.script.noCrossRefs.size() == 2 &&
        n.script.noCrossRefs[0].outputSections.size == 3 &&
        n.script.noCrossRefs[0].outputSections[2] == ".c" &&
        n.script.noCrossRefs[1].toFirst);
}

// What lld evaluates while reading has no symbols and no location counter.
void testParseTime() {
  auto err = [](StringRef text) {
    Parse p(text);
    return p.err;
  };
  CHECK(err("PHDRS { a PT_LOAD FLAGS(1 + ADDR(.x) + SIZEOF(.x) + ALIGNOF(.x)"
            " + LOADADDR(.x) + DEFINED(y) + SIZEOF_HEADERS); }")
            .empty());
  CHECK(Parse("PHDRS { a PT_LOAD FLAGS(1 + ALIGNOF(.x) + ALIGN(8)); }")
            .script.phdrsCommands[0]
            .flags == 2u);
  CHECK(err("PHDRS { a PT_LOAD FLAGS(.); }") ==
        "ld.lld: error: a.lds:1: unable to get location counter value\n");
  CHECK(err("SECTIONS { .a (TYPE = sym) : {} }") ==
        "ld.lld: error: a.lds:1: symbol not found: sym\n");
  CHECK(err("SECTIONS { .a : {} =CONSTANT(COMMONPAGESIZE) }") ==
        "ld.lld: error: a.lds:1: unable to calculate page size\n");
  // An error from the expression does not stop the lexer's own error.
  CHECK(err("PHDRS { a PT_LOAD FLAGS(1/0") ==
        "ld.lld: error: a.lds:1: unexpected EOF\n"
        "ld.lld: error: a.lds:1: division by zero\n");
  CHECK(err("SECTIONS { .a : {} =0x100000000 }") ==
        "ld.lld: error: a.lds:1: filler expression result does not fit 32-bit:"
        " 0x100000000\n"
        ">>> SECTIONS { .a : {} =0x100000000 }\n"
        ">>>                     ^\n");
  // =fill is one primary: what follows `=1` starts the next description,
  // here a section named `+2` at address `.b`.
  Parse fill("SECTIONS { .a : {} =1+2 .b : {} }");
  auto *plus2 = fill.command<OutputSectionDesc>(1);
  CHECK(fill.err.empty() && plus2 && plus2->name == "+2" &&
        plus2->addrExpr.node->kind == ExprNode::Symbol &&
        plus2->addrExpr.node->name == ".b");
  Parse ok("SECTIONS { .b : {} =0x12345678 .c : {} = 7 .d : { FILL(0xab) } }");
  CHECK(ok.err.empty());
  CHECK(toHex(*ok.command<OutputSectionDesc>(0)->filler) == "12345678");
  CHECK(toHex(*ok.command<OutputSectionDesc>(1)->filler) == "00000007");
  CHECK(toHex(*ok.command<OutputSectionDesc>(2)->filler) == "000000ab");
}

void testDiagnostics() {
  auto first = [](StringRef text) {
    Parse p(text);
    StringRef e = p.err;
    e.consume_front("ld.lld: error: a.lds:");
    return e.substr(0, e.find('\n')).str();
  };
  CHECK(first("FOO") == "1: unknown directive: FOO");
  CHECK(first("\n\nSECTIONS {") == "3: unexpected EOF");
  CHECK(first("SECTIONS { .a : { *(.text } }") ==
        "1: section pattern is expected");
  CHECK(first("SECTIONS { .a : { *(EXCLUDE_FILE(a.o)) } }") ==
        "1: section pattern is expected");
  CHECK(first("SECTIONS { .a : { ( } }") == "1: expected filename pattern");
  // `(FOO)` is an address unless FOO is a section type keyword.
  CHECK(first("SECTIONS { .a (FOO) : { } }").empty());
  CHECK(first("SECTIONS { .a 0 (FOO) : { } }") ==
        "1: unknown section directive: FOO");
  CHECK(first("SECTIONS { .a (TYPE=SHT_FOO) : { } }") ==
        "1: unknown section type SHT_FOO");
  CHECK(first("SECTIONS { .a : AT(0) { } AT>rom }") ==
        "ld.lld: error: section can't have both LMA and a load region");
  CHECK(first("SECTIONS { .a : { } } INSERT NEAR .b;") ==
        "1: expected AFTER/BEFORE, but got 'NEAR'");
  CHECK(first("SECTIONS { .a : { INPUT_SECTION_FLAGS(SHF_FOO) *(.a) } }") ==
        "1: unrecognised flag: SHF_FOO");
  CHECK(first("SECTIONS { .a : { INPUT_SECTION_FLAGS(1 | 2) *(.a) } }") ==
        "1: expected & or )");
  CHECK(first("SECTIONS { .a : { FILL 1 } }") == "1: ( expected, but got 1");
  CHECK(first("SECTIONS { CLASS(c) {} CLASS(c) {} }") ==
        "1: section class 'c' already defined");
  CHECK(first("SECTIONS { CLASS(c) { CLASS(d) } }") ==
        "1: section class 'c' references class 'd'");
  CHECK(first("PROVIDE(x);") == "1: = expected, but got )");
  CHECK(first("x = 1") == "1: unexpected EOF");
  CHECK(first("MEMORY { r : ORIGIN = 0, LENGTH = 1 r : o = 0, l = 1 }") ==
        "1: region 'r' already defined");
  CHECK(first("MEMORY { r (z) : o = 0, l = 1 }") ==
        "1: invalid memory region attribute");
  CHECK(first("MEMORY { r : FOO = 0, l = 1 }") ==
        "1: expected one of: ORIGIN, org, or o");
  CHECK(first("MEMORY { r : o = 0, l = 1 } REGION_ALIAS(r, r)") ==
        "1: redefinition of memory region 'r'");
  CHECK(first("REGION_ALIAS(a, r)") == "1: memory region 'r' is not defined");
  CHECK(first("PHDRS { a PT_FOO; }") ==
        "1: invalid program header type: PT_FOO");
  CHECK(first("PHDRS { a PT_LOAD FOO; }") ==
        "1: unexpected header attribute: FOO");
  CHECK(first("x = 1 + /* unclosed") ==
        "1: unclosed comment in a linker script");
  CHECK(first("x = \"unclosed;") == "1: unclosed quote");
  CHECK(first("SECTIONS { .a : { *(.[) } }") ==
        "ld.lld: error: invalid glob pattern, unmatched '[': .[");
  CHECK(first("INCLUDE \"a.lds\"") ==
        "1: there is a cycle in linker script INCLUDEs");
  CHECK(first("INCLUDE \"no-such-file\"") ==
        "1: cannot find linker script no-such-file");

  // Only the first error of a script is kept, with its line and a caret.
  Parse p("SECTIONS {\n  .a : { *(.a) }\n  .b ] { }\n  .c ] { }\n}\n");
  CHECK(p.err == "ld.lld: error: a.lds:3: malformed number: ]\n"
                 ">>>   .b ] { }\n>>>      ^\n");
  CHECK(p.ctx.e.errorCount == 1);
  // A later buffer is not read once there is an error.
  size_t numCommands = p.script.sectionCommands.size();
  p.more("y=1", Parse::Defsym);
  CHECK(p.ctx.e.errorCount == 1 &&
        p.script.sectionCommands.size() == numCommands);
}

// The scripts of one link share the state: regions, classes and the order.
void testSeveralScripts() {
  Parse p("MEMORY { ram : o = 0x100, l = 0x200 } a = 1;");
  p.more("b = ORIGIN(ram) + a; SECTIONS { .x : { *(.x) } }");
  p.more("c=b+2", Parse::Defsym);
  CHECK(p.err.empty() && p.script.sectionCommands.size() == 4);
  auto *b = p.command<SymbolAssignment>(1);
  CHECK(b->symOrder == 2 && b->location == "a.lds:1");
  auto *c = p.command<SymbolAssignment>(3);
  CHECK(c->name == "c" && c->symOrder == 0 && c->location == "--defsym" &&
        c->commandString.empty());
  CHECK(p.script.referencedSymbols == (SmallVector<StringRef, 0>{"a", "b"}));

  // Symbols a script refers to become undefined symbols; a PROVIDE's only if
  // something refers to the provided name, and then transitively.
  Parse q("PROVIDE(p1 = r1 + p2); PROVIDE(p2 = r2); PROVIDE(p3 = r3); x = r4;");
  q.ctx.symtab->addUnusedUndefined("p1");
  q.script.addScriptReferencedSymbolsToSymTable();
  CHECK(q.ctx.symtab->find("r4") && q.ctx.symtab->find("r1") &&
        q.ctx.symtab->find("r2") && !q.ctx.symtab->find("r3"));
  CHECK(q.ctx.symtab->find("r1")->referenced);
  CHECK(q.script.shouldAddProvideSym("p2") &&
        !q.script.shouldAddProvideSym("p3"));
}
} // namespace

int main() {
  testNumbers();
  testPrecedence();
  testBuiltins();
  testSectionRelative();
  testCompound();
  testSections();
  testRelroAndInsert();
  testOverlayAndClasses();
  testMemoryAndPhdrs();
  testParseTime();
  testDiagnostics();
  testSeveralScripts();
  if (failures) {
    fprintf(stderr, "script tests: %d check(s) failed\n", failures);
    return 1;
  }
  printf("script tests: passed\n");
  return 0;
}
