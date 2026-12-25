//===- ScriptParser.cpp - the front-end part of lld/ELF/ScriptParser.cpp --===//

// A recursive-descent parser for linker scripts, version scripts and dynamic
// lists. Results go to Config and to the AST in LinkerScript.h.

#include "ScriptParser.h"
#include "Driver.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "ScriptLexer.h"
#include "Support/TimeProfiler.h"
#include "SymbolTable.h"
#include <memory>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
template <class T> struct SaveAndRestore {
  SaveAndRestore(T &x, T newValue) : x(x), old(std::move(x)) {
    x = std::move(newValue);
  }
  ~SaveAndRestore() { x = std::move(old); }
  const T &get() { return old; }
  T &x;
  T old;
};

class ScriptParser final : ScriptLexer {
public:
  ScriptParser(Ctx &ctx, MemoryBufferRef mb) : ScriptLexer(ctx, mb), ctx(ctx) {}

  void readLinkerScript();
  void readVersionScript();
  void readDynamicList();
  void readDefsym();

private:
  void addFile(StringRef path);

  void readAsNeeded();
  void readEntry();
  void readExtern();
  void readGroup();
  void readInclude(std::function<void(StringRef)> readStmt);
  void readInput();
  void readLinkerScriptStmt(StringRef tok);
  void readMemory();
  void readMemoryStmt(StringRef tok);
  void readOutput();
  void readOutputArch();
  void readOutputFormat();
  void readOverwriteSections();
  void readPhdrs();
  void readRegionAlias();
  void readSearchDir();
  void readSections();
  void readSectionsStmt(SmallVectorImpl<SectionCommand *> &v, StringRef tok);
  void readOutputSectionStmt(OutputSectionDesc &osec, StringRef tok);
  void readStmts(std::function<void(StringRef)> readStmt);
  void readTarget();
  void readVersion();
  void readVersionScriptCommand();
  void readNoCrossRefs(bool to);

  StringRef readName();
  SymbolAssignment *readSymbolAssignment(StringRef name);
  ByteCommand *readByteCommand(StringRef tok);
  std::array<uint8_t, 4> readFill();
  bool readSectionDirective(OutputSectionDesc *cmd, StringRef tok);
  void readSectionAddressType(OutputSectionDesc *cmd);
  OutputSectionDesc *readOverlaySectionDescription();
  OutputSectionDesc *readOutputSectionDescription(StringRef outSec);
  SmallVector<SectionCommand *, 0> readOverlay();
  SectionClassDesc *readSectionClassDescription();
  StringRef readSectionClassName();
  ArenaVec<StringRef> readOutputSectionPhdrs();
  std::pair<uint64_t, uint64_t> readInputSectionFlags();
  InputSectionDescription *readInputSectionDescription(StringRef tok);
  StringMatcher readFilePatterns();
  SmallVector<SectionPattern, 0> readInputSectionsList();
  InputSectionDescription *readInputSectionRules(StringRef filePattern,
                                                 uint64_t withFlags,
                                                 uint64_t withoutFlags);
  unsigned readPhdrType();
  SortSectionPolicy peekSortKind();
  SortSectionPolicy readSortKind();
  SymbolAssignment *readProvideHidden(bool provide, bool hidden);
  SymbolAssignment *readAssignment(StringRef tok);
  void readSort();
  Expr readAssert();
  Expr readConstant();
  Expr getPageSize();

  Expr readMemoryAssignment(StringRef, StringRef, StringRef);
  void readMemoryAttributes(MemoryRegion &mr);

  Expr readExpr();
  Expr readExpr1(Expr lhs, int minPrec);
  StringRef readParenName();
  Expr readPrimary();
  Expr readTernary(Expr cond);
  Expr readParenExpr();

  // For parsing version script.
  SmallVector<SymbolVersion, 0> readVersionExtern();
  void readAnonymousDeclaration();
  void readVersionDeclaration(StringRef verStr);

  std::pair<SmallVector<SymbolVersion, 0>, SmallVector<SymbolVersion, 0>>
  readSymbols();

  StringRef getLocation() { return ctx.saver.save(getCurrentLocation()); }
  ExprNode *makeExpr(ExprNode::Kind kind, Expr l = {}, Expr r = {});
  ExprNode *makeExpr(ExprNode::Kind kind, OutputSectionDesc *osd);
  Expr constant(uint64_t val);
  Expr checkAlignment(Expr e, StringRef loc);

  Ctx &ctx;

  // If we are currently parsing a PROVIDE|PROVIDE_HIDDEN command,
  // then this member is set to the PROVIDE symbol name.
  std::optional<StringRef> activeProvideSym;
};
} // namespace

static StringRef unquote(StringRef s) {
  if (s.starts_with("\""))
    return s.substr(1, s.size() - 2);
  return s;
}

ExprNode *ScriptParser::makeExpr(ExprNode::Kind kind, Expr l, Expr r) {
  auto *n = make<ExprNode>(kind);
  n->l = l;
  n->r = r;
  return n;
}

ExprNode *ScriptParser::makeExpr(ExprNode::Kind kind, OutputSectionDesc *osd) {
  ExprNode *n = makeExpr(kind);
  n->osd = osd;
  return n;
}

Expr ScriptParser::constant(uint64_t val) {
  ExprNode *n = makeExpr(ExprNode::Constant);
  n->val = val;
  return n;
}

void ScriptParser::readDynamicList() {
  SaveAndRestore saved(lexState, State::VersionNode);
  expect("{");
  auto [locals, globals] = readSymbols();
  expect(";");

  StringRef tok = peek();
  if (tok.size()) {
    setError("EOF expected, but got " + tok);
    return;
  }
  if (!locals.empty()) {
    setError("\"local:\" scope not supported in --dynamic-list");
    return;
  }

  for (SymbolVersion v : globals)
    ctx.arg.dynamicList.push_back(v);
}

void ScriptParser::readVersionScript() {
  readVersionScriptCommand();
  StringRef tok = peek();
  if (tok.size())
    setError("EOF expected, but got " + tok);
}

void ScriptParser::readVersionScriptCommand() {
  SaveAndRestore saved(lexState, State::VersionNode);
  if (consume("{")) {
    readAnonymousDeclaration();
    return;
  }

  if (atEOF())
    setError("unexpected EOF");
  while (peek() != "}" && !atEOF()) {
    StringRef verStr = next();
    if (verStr == "{") {
      setError("anonymous version definition is used in "
               "combination with other version definitions");
      return;
    }
    expect("{");
    readVersionDeclaration(verStr);
  }
}

void ScriptParser::readVersion() {
  expect("{");
  readVersionScriptCommand();
  expect("}");
}

void ScriptParser::readLinkerScript() {
  readStmts([&](StringRef t) { readLinkerScriptStmt(t); });
}

void ScriptParser::readLinkerScriptStmt(StringRef tok) {
  if (tok == ";")
    return;

  if (tok == "ENTRY") {
    readEntry();
  } else if (tok == "EXTERN") {
    readExtern();
  } else if (tok == "GROUP") {
    readGroup();
  } else if (tok == "INCLUDE") {
    readInclude([&](StringRef t) { readLinkerScriptStmt(t); });
  } else if (tok == "INPUT") {
    readInput();
  } else if (tok == "MEMORY") {
    readMemory();
  } else if (tok == "OUTPUT") {
    readOutput();
  } else if (tok == "OUTPUT_ARCH") {
    readOutputArch();
  } else if (tok == "OUTPUT_FORMAT") {
    readOutputFormat();
  } else if (tok == "OVERWRITE_SECTIONS") {
    readOverwriteSections();
  } else if (tok == "PHDRS") {
    readPhdrs();
  } else if (tok == "REGION_ALIAS") {
    readRegionAlias();
  } else if (tok == "SEARCH_DIR") {
    readSearchDir();
  } else if (tok == "SECTIONS") {
    readSections();
  } else if (tok == "TARGET") {
    readTarget();
  } else if (tok == "VERSION") {
    readVersion();
  } else if (tok == "NOCROSSREFS") {
    readNoCrossRefs(/*to=*/false);
  } else if (tok == "NOCROSSREFS_TO") {
    readNoCrossRefs(/*to=*/true);
  } else if (SymbolAssignment *cmd = readAssignment(tok)) {
    ctx.script->sectionCommands.push_back(cmd);
  } else {
    setError("unknown directive: " + tok);
  }
}

void ScriptParser::readDefsym() {
  if (errCount(ctx))
    return;
  SaveAndRestore saved(lexState, State::Expr);
  StringRef name = readName();
  expect("=");
  Expr e = readExpr();
  if (!atEOF())
    setError("EOF expected, but got " + next());
  auto *cmd = make<SymbolAssignment>(name, e, 0, curBuf.filename);
  ctx.script->sectionCommands.push_back(cmd);
}

void ScriptParser::readNoCrossRefs(bool to) {
  expect("(");
  NoCrossRefCommand cmd{{}, to};
  while (auto tok = till(")"))
    cmd.outputSections.push_back(unquote(tok));
  if (cmd.outputSections.size < 2)
    Warn(ctx) << getCurrentLocation()
              << ": ignored with fewer than 2 output sections";
  else
    ctx.script->noCrossRefs.push_back(std::move(cmd));
}

void ScriptParser::addFile(StringRef s) {
  if (ctx.script->parseOnly)
    return;
  if (curBuf.isUnderSysroot && s.starts_with("/")) {
    std::string path = ctx.arg.sysroot + s;
    if (fs::exists(path))
      ctx.driver.addFile(ctx.saver.save(path), /*withLOption=*/false);
    else
      setError("cannot find " + s + " inside " + ctx.arg.sysroot);
    return;
  }

  if (s.starts_with("/")) {
    // Case 1: s is an absolute path. Just open it.
    ctx.driver.addFile(s, /*withLOption=*/false);
  } else if (s.starts_with("=")) {
    // Case 2: relative to the sysroot.
    if (ctx.arg.sysroot.empty())
      ctx.driver.addFile(s.substr(1), /*withLOption=*/false);
    else
      ctx.driver.addFile(ctx.saver.save(ctx.arg.sysroot + "/" + s.substr(1)),
                         /*withLOption=*/false);
  } else if (s.starts_with("-l")) {
    // Case 3: search in the list of library paths.
    ctx.driver.addLibrary(s.substr(2));
  } else {
    // Case 4: s is a relative path. Search in the directory of the script file.
    StringRef directory = path::parent_path(curBuf.filename);
    if (!directory.empty()) {
      std::string path = directory.str();
      path::append(path, s);
      if (fs::exists(path)) {
        ctx.driver.addFile(ctx.saver.save(path), /*withLOption=*/false);
        return;
      }
    }
    // Then search in the current working directory.
    if (fs::exists(s)) {
      ctx.driver.addFile(s, /*withLOption=*/false);
    } else {
      // Finally, search in the list of library paths.
      if (std::optional<std::string> path = findFromSearchPaths(ctx, s))
        ctx.driver.addFile(ctx.saver.save(*path), /*withLOption=*/true);
      else
        setError("unable to find " + s);
    }
  }
}

void ScriptParser::readAsNeeded() {
  expect("(");
  bool orig = ctx.arg.asNeeded;
  ctx.arg.asNeeded = true;
  while (auto tok = till(")"))
    addFile(unquote(tok));
  ctx.arg.asNeeded = orig;
}

void ScriptParser::readEntry() {
  // -e <symbol> takes predecence over ENTRY(<symbol>).
  expect("(");
  StringRef name = readName();
  if (ctx.arg.entry.empty())
    ctx.arg.entry = name;
  expect(")");
}

void ScriptParser::readExtern() {
  expect("(");
  while (auto tok = till(")"))
    ctx.arg.undefined.push_back(unquote(tok));
}

void ScriptParser::readGroup() {
  SaveAndRestore saved(ctx.driver.isInGroup, true);
  readInput();
  if (!saved.get())
    ++ctx.driver.nextGroupId;
}

void ScriptParser::readInclude(std::function<void(StringRef)> readStmt) {
  StringRef name = readName();
  if (!activeFilenames.insert(name).second) {
    setError("there is a cycle in linker script INCLUDEs");
    return;
  }

  std::optional<std::string> path = searchScript(ctx, name);
  if (!path) {
    setError("cannot find linker script " + name);
    return;
  }
  std::optional<MemoryBufferRef> mb = readFile(ctx, ctx.saver.save(*path));
  if (!mb)
    return;
  SaveAndRestore savedBuf(curBuf, Buffer(ctx, *mb));
  SaveAndRestore savedPrevTok(prevTok, StringRef());
  SaveAndRestore savedPrevTokLine(prevTokLine, size_t(1));
  readStmts(readStmt);
  eof = false;
  activeFilenames.erase(name);
}

void ScriptParser::readStmts(std::function<void(StringRef)> readStmt) {
  while (!atEOF()) {
    StringRef tok = next();
    if (atEOF())
      return;
    readStmt(tok);
  }
}

void ScriptParser::readInput() {
  expect("(");
  while (auto tok = till(")")) {
    if (tok == "AS_NEEDED")
      readAsNeeded();
    else
      addFile(unquote(tok));
  }
}

void ScriptParser::readOutput() {
  // -o <file> takes predecence over OUTPUT(<file>).
  expect("(");
  StringRef name = readName();
  if (ctx.arg.outputFile.empty())
    ctx.arg.outputFile = name;
  expect(")");
}

void ScriptParser::readOutputArch() {
  // OUTPUT_ARCH is ignored for now.
  expect("(");
  while (till(")"))
    ;
}

static std::pair<ELFKind, uint16_t> parseBfdName(StringRef s) {
  static const struct {
    StringRef name;
    ELFKind kind;
    uint16_t machine;
  } names[] = {
      {"elf32-i386", ELF32LEKind, EM_386},
      {"elf32-avr", ELF32LEKind, EM_AVR},
      {"elf32-iamcu", ELF32LEKind, EM_IAMCU},
      {"elf32-littlearm", ELF32LEKind, EM_ARM},
      {"elf32-bigarm", ELF32BEKind, EM_ARM},
      {"elf32-x86-64", ELF32LEKind, EM_X86_64},
      {"elf64-aarch64", ELF64LEKind, EM_AARCH64},
      {"elf64-littleaarch64", ELF64LEKind, EM_AARCH64},
      {"elf64-bigaarch64", ELF64BEKind, EM_AARCH64},
      {"elf32-powerpc", ELF32BEKind, EM_PPC},
      {"elf32-powerpcle", ELF32LEKind, EM_PPC},
      {"elf64-powerpc", ELF64BEKind, EM_PPC64},
      {"elf64-powerpcle", ELF64LEKind, EM_PPC64},
      {"elf64-x86-64", ELF64LEKind, EM_X86_64},
      {"elf32-tradbigmips", ELF32BEKind, EM_MIPS},
      {"elf32-bigmips", ELF32BEKind, EM_MIPS},
      {"elf32-ntradbigmips", ELF32BEKind, EM_MIPS},
      {"elf32-tradlittlemips", ELF32LEKind, EM_MIPS},
      {"elf32-ntradlittlemips", ELF32LEKind, EM_MIPS},
      {"elf64-tradbigmips", ELF64BEKind, EM_MIPS},
      {"elf64-tradlittlemips", ELF64LEKind, EM_MIPS},
      {"elf32-littleriscv", ELF32LEKind, EM_RISCV},
      {"elf64-littleriscv", ELF64LEKind, EM_RISCV},
      {"elf64-sparc", ELF64BEKind, EM_SPARCV9},
      {"elf32-msp430", ELF32LEKind, EM_MSP430},
      {"elf32-loongarch", ELF32LEKind, EM_LOONGARCH},
      {"elf64-loongarch", ELF64LEKind, EM_LOONGARCH},
      {"elf64-s390", ELF64BEKind, EM_S390},
      {"elf32-hexagon", ELF32LEKind, EM_HEXAGON},
      {"elf32-littlehexagon", ELF32LEKind, EM_HEXAGON},
  };
  for (auto &n : names)
    if (n.name == s)
      return {n.kind, n.machine};
  return {ELFNoneKind, EM_NONE};
}

// Reads an OUTPUT_FORMAT(bfdname) or OUTPUT_FORMAT(default, big, little).
void ScriptParser::readOutputFormat() {
  expect("(");

  StringRef s = readName();
  if (!consume(")")) {
    expect(",");
    StringRef tmp = readName();
    if (ctx.arg.optEB)
      s = tmp;
    expect(",");
    tmp = readName();
    if (ctx.arg.optEL)
      s = tmp;
    consume(")");
  }
  // If more than one OUTPUT_FORMAT is specified, only the first is checked.
  if (!ctx.arg.bfdname.empty())
    return;
  ctx.arg.bfdname = s;

  if (s == "binary") {
    ctx.arg.oFormatBinary = true;
    return;
  }

  if (s.consume_back("-freebsd"))
    ctx.arg.osabi = ELFOSABI_FREEBSD;

  std::tie(ctx.arg.ekind, ctx.arg.emachine) = parseBfdName(s);
  if (ctx.arg.emachine == EM_NONE)
    setError("unknown output format name: " + ctx.arg.bfdname);
  if (ctx.arg.emachine == EM_MSP430)
    ctx.arg.osabi = ELFOSABI_STANDALONE;
}

void ScriptParser::readPhdrs() {
  expect("{");
  while (auto tok = till("}")) {
    PhdrsCommand cmd;
    cmd.name = tok;
    cmd.type = readPhdrType();

    while (!errCount(ctx) && !consume(";")) {
      if (consume("FILEHDR"))
        cmd.hasFilehdr = true;
      else if (consume("PHDRS"))
        cmd.hasPhdrs = true;
      else if (consume("AT"))
        cmd.lmaExpr = readParenExpr();
      else if (consume("FLAGS"))
        cmd.flags = readParenExpr()(ctx).getValue();
      else
        setError("unexpected header attribute: " + next());
    }

    ctx.script->phdrsCommands.push_back(cmd);
  }
}

void ScriptParser::readRegionAlias() {
  expect("(");
  StringRef alias = readName();
  expect(",");
  StringRef name = readName();
  expect(")");

  if (ctx.script->memoryRegions.contains(alias))
    setError("redefinition of memory region '" + alias + "'");
  if (!ctx.script->memoryRegions.contains(name))
    setError("memory region '" + name + "' is not defined");
  MemoryRegion *region = ctx.script->memoryRegions[name];
  ctx.script->memoryRegions.try_emplace(alias, region);
}

void ScriptParser::readSearchDir() {
  expect("(");
  StringRef name = readName();
  if (!ctx.arg.nostdlib)
    ctx.arg.searchPaths.push_back(name);
  expect(")");
}

// This reads an overlay description. Overlays are used to describe output
// sections that use the same virtual memory range.
SmallVector<SectionCommand *, 0> ScriptParser::readOverlay() {
  Expr addrExpr;
  if (!consume(":")) {
    addrExpr = readExpr();
    expect(":");
  }
  bool noCrossRefs = consume("NOCROSSREFS");
  Expr lmaExpr = consume("AT") ? readParenExpr() : Expr{};
  expect("{");

  SmallVector<SectionCommand *, 0> v;
  SmallVector<OutputSectionDesc *, 0> descs;
  Expr maxSize = constant(0);
  while (!errCount(ctx) && !consume("}")) {
    // VA is the same for all sections. The LMAs are consecutive in memory
    // starting from the base load address.
    OutputSectionDesc *osd = readOverlaySectionDescription();
    osd->addrExpr = addrExpr;
    if (!descs.empty()) {
      osd->lmaExpr =
          makeExpr(ExprNode::Add, makeExpr(ExprNode::Loadaddr, descs.back()),
                   makeExpr(ExprNode::Sizeof, descs.back()));
    } else {
      osd->lmaExpr = lmaExpr;
      // Use first section address for subsequent sections. Ensure the first
      // section, even if empty, is not discarded.
      osd->usedInExpression = true;
      addrExpr = makeExpr(ExprNode::Addr, osd);
    }
    maxSize = makeExpr(ExprNode::Max, maxSize, makeExpr(ExprNode::Sizeof, osd));
    v.push_back(osd);
    descs.push_back(osd);
  }
  if (!descs.empty())
    descs.front()->firstInOverlay = true;
  if (consume(">")) {
    StringRef regionName = readName();
    for (OutputSectionDesc *od : descs)
      od->memoryRegionName = regionName;
  }
  if (noCrossRefs) {
    NoCrossRefCommand cmd;
    for (OutputSectionDesc *od : descs)
      cmd.outputSections.push_back(od->name);
    ctx.script->noCrossRefs.push_back(std::move(cmd));
  }

  // At the end of the overlay, the location counter is the overlay's address
  // plus the size of its largest section: a `.` assignment that says so. An
  // empty overlay without an address leaves `.` unchanged.
  Expr moveDot = makeExpr(
      ExprNode::Add, addrExpr ? addrExpr : makeExpr(ExprNode::Dot), maxSize);
  v.push_back(make<SymbolAssignment>(".", moveDot, 0, getLocation()));
  return v;
}

SectionClassDesc *ScriptParser::readSectionClassDescription() {
  StringRef name = readSectionClassName();
  SectionClassDesc *desc = make<SectionClassDesc>(name);
  if (!ctx.script->sectionClasses.insert({name, desc}).second)
    setError("section class '" + name + "' already defined");
  expect("{");
  while (auto tok = till("}")) {
    if (tok == "(" || tok == ")") {
      setError("expected filename pattern");
    } else if (peek() == "(") {
      InputSectionDescription *isd = readInputSectionDescription(tok);
      if (!isd->classRef.empty())
        setError("section class '" + name + "' references class '" +
                 isd->classRef + "'");
      desc->commands.push_back(isd);
    }
  }
  return desc;
}

StringRef ScriptParser::readSectionClassName() {
  expect("(");
  StringRef name = unquote(next());
  expect(")");
  return name;
}

void ScriptParser::readOverwriteSections() {
  expect("{");
  while (auto tok = till("}"))
    ctx.script->overwriteSections.push_back(readOutputSectionDescription(tok));
}

void ScriptParser::readSections() {
  expect("{");
  SmallVector<SectionCommand *, 0> v;
  while (auto tok = till("}"))
    readSectionsStmt(v, tok);

  // If DATA_SEGMENT_RELRO_END is absent, for sections after DATA_SEGMENT_ALIGN,
  // the relro fields should be cleared.
  if (!ctx.script->seenRelroEnd)
    for (SectionCommand *cmd : v)
      if (auto *osd = dyn_cast<OutputSectionDesc>(cmd))
        osd->relro = false;

  ctx.script->sectionCommands.insert(ctx.script->sectionCommands.end(),
                                     v.begin(), v.end());

  if (atEOF() || !consume("INSERT")) {
    ctx.script->hasSectionsCommand = true;
    return;
  }

  bool isAfter = false;
  if (consume("AFTER"))
    isAfter = true;
  else if (!consume("BEFORE"))
    setError("expected AFTER/BEFORE, but got '" + next() + "'");
  StringRef where = readName();
  SmallVector<StringRef, 0> names;
  for (SectionCommand *cmd : v)
    if (auto *os = dyn_cast<OutputSectionDesc>(cmd))
      names.push_back(os->name);
  if (!names.empty())
    ctx.script->insertCommands.push_back({saveArray(names), isAfter, where});
}

void ScriptParser::readSectionsStmt(SmallVectorImpl<SectionCommand *> &v,
                                    StringRef tok) {
  if (tok == "OVERLAY") {
    for (SectionCommand *cmd : readOverlay())
      v.push_back(cmd);
    return;
  }
  if (tok == "CLASS") {
    v.push_back(readSectionClassDescription());
    return;
  }
  if (tok == "INCLUDE") {
    readInclude([&](StringRef t) { readSectionsStmt(v, t); });
    return;
  }

  if (SectionCommand *cmd = readAssignment(tok))
    v.push_back(cmd);
  else
    v.push_back(readOutputSectionDescription(tok));
}

void ScriptParser::readTarget() {
  // TARGET(foo) is an alias for "--format foo".
  expect("(");
  StringRef tok = readName();
  expect(")");

  if (tok.starts_with("elf"))
    ctx.arg.formatBinary = false;
  else if (tok == "binary")
    ctx.arg.formatBinary = true;
  else
    setError("unknown target: " + tok);
}

namespace {
struct Operator {
  StringRef op;
  int prec;
  ExprNode::Kind kind;
};
} // namespace

// The entry of a binary operator or "?". Anything else ends an expression.
static Operator getOperator(StringRef op) {
  static const Operator table[] = {
      {"*", 11, ExprNode::Mul},    {"/", 11, ExprNode::Div},
      {"%", 11, ExprNode::Mod},    {"+", 10, ExprNode::Add},
      {"-", 10, ExprNode::Sub},    {"<<", 9, ExprNode::Shl},
      {">>", 9, ExprNode::Shr},    {"<", 8, ExprNode::Lt},
      {"<=", 8, ExprNode::Le},     {">", 8, ExprNode::Gt},
      {">=", 8, ExprNode::Ge},     {"==", 7, ExprNode::Eq},
      {"!=", 7, ExprNode::Ne},     {"&", 6, ExprNode::BitAnd},
      {"^", 5, ExprNode::BitXor},  {"|", 4, ExprNode::BitOr},
      {"&&", 3, ExprNode::LogAnd}, {"||", 2, ExprNode::LogOr},
      {"?", 1, ExprNode::Ternary},
  };
  for (const Operator &e : table)
    if (e.op == op)
      return e;
  return {op, -1, ExprNode::Constant};
}

StringMatcher ScriptParser::readFilePatterns() {
  StringMatcher matcher;
  while (auto tok = till(")"))
    matcher.addPattern(SingleStringMatcher(tok));
  return matcher;
}

SortSectionPolicy ScriptParser::peekSortKind() {
  StringRef tok = peek();
  if (tok == "REVERSE")
    return SortSectionPolicy::Reverse;
  if (tok == "SORT" || tok == "SORT_BY_NAME")
    return SortSectionPolicy::Name;
  if (tok == "SORT_BY_ALIGNMENT")
    return SortSectionPolicy::Alignment;
  if (tok == "SORT_BY_INIT_PRIORITY")
    return SortSectionPolicy::Priority;
  if (tok == "SORT_NONE")
    return SortSectionPolicy::None;
  return SortSectionPolicy::Default;
}

SortSectionPolicy ScriptParser::readSortKind() {
  SortSectionPolicy ret = peekSortKind();
  if (ret != SortSectionPolicy::Default)
    skip();
  return ret;
}

// Reads `<exclude>? <pattern>+` groups. `*(.foo EXCLUDE_FILE (a.o) .bar)` is
// .foo in any file and .bar in any file but a.o.
SmallVector<SectionPattern, 0> ScriptParser::readInputSectionsList() {
  SmallVector<SectionPattern, 0> ret;
  while (!errCount(ctx) && peek() != ")") {
    StringMatcher excludeFilePat;
    if (consume("EXCLUDE_FILE")) {
      expect("(");
      excludeFilePat = readFilePatterns();
    }

    StringMatcher sectionMatcher;
    // Break if the next token is ), EXCLUDE_FILE, or SORT*. lld does not
    // stop at EOF: it adds empty patterns until memory runs out.
    while (!errCount(ctx) && !atEOF() &&
           peekSortKind() == SortSectionPolicy::Default) {
      StringRef s = peek();
      if (s == ")" || s == "EXCLUDE_FILE")
        break;
      // Detect common mistakes when certain non-wildcard meta characters are
      // used without a closing ')'.
      if (!s.empty() && strchr("(){}", s[0])) {
        skip();
        setError("section pattern is expected");
        break;
      }
      sectionMatcher.addPattern(readName());
    }

    if (!sectionMatcher.empty())
      ret.push_back({std::move(excludeFilePat), std::move(sectionMatcher)});
    else if (excludeFilePat.empty())
      break;
    else
      setError("section pattern is expected");
  }
  return ret;
}

// Reads `file(<section-list>)`, where a list may be wrapped in one or two
// SORT*() calls; readInputSectionsList reads the list.
InputSectionDescription *
ScriptParser::readInputSectionRules(StringRef filePattern, uint64_t withFlags,
                                    uint64_t withoutFlags) {
  auto *cmd =
      make<InputSectionDescription>(filePattern, withFlags, withoutFlags);
  expect("(");

  SmallVector<SectionPattern, 0> patterns;
  while (peek() != ")" && !atEOF()) {
    SortSectionPolicy outer = readSortKind();
    SortSectionPolicy inner = SortSectionPolicy::Default;
    if (outer != SortSectionPolicy::Default) {
      expect("(");
      inner = readSortKind();
    }
    if (inner != SortSectionPolicy::Default)
      expect("(");
    SmallVector<SectionPattern, 0> v = readInputSectionsList();
    if (inner != SortSectionPolicy::Default)
      expect(")");
    if (outer != SortSectionPolicy::Default)
      expect(")");

    for (SectionPattern &pat : v) {
      pat.sortInner = inner;
      pat.sortOuter = outer;
    }

    std::move(v.begin(), v.end(), std::back_inserter(patterns));
  }
  expect(")");
  cmd->sectionPatterns = saveArray(patterns);
  return cmd;
}

InputSectionDescription *
ScriptParser::readInputSectionDescription(StringRef tok) {
  // Input section wildcard can be surrounded by KEEP.
  // https://sourceware.org/binutils/docs/ld/Input-Section-Keep.html#Input-Section-Keep
  const bool keep = tok == "KEEP";
  uint64_t withFlags = 0;
  uint64_t withoutFlags = 0;
  if (keep)
    expect("(");
  if (keep ? consume("INPUT_SECTION_FLAGS") : tok == "INPUT_SECTION_FLAGS") {
    std::tie(withFlags, withoutFlags) = readInputSectionFlags();
    tok = next();
  } else if (keep) {
    tok = next();
  }
  InputSectionDescription *cmd;
  if (tok == "CLASS")
    cmd = make<InputSectionDescription>(StringRef{}, withFlags, withoutFlags,
                                        readSectionClassName());
  else
    cmd = readInputSectionRules(tok, withFlags, withoutFlags);
  if (keep) {
    expect(")");
    ctx.script->keptSections.push_back(cmd);
  }
  return cmd;
}

void ScriptParser::readSort() {
  expect("(");
  expect("CONSTRUCTORS");
  expect(")");
}

Expr ScriptParser::readAssert() {
  expect("(");
  Expr e = readExpr();
  expect(",");
  StringRef msg = readName();
  expect(")");

  ExprNode *n = makeExpr(ExprNode::Assert, e);
  n->name = msg;
  return n;
}

using NamedConstant = std::pair<StringRef, uint32_t>;
#define CASE_ENT(X) {#X, X}
static const NamedConstant sectionTypes[] = {
    CASE_ENT(SHT_PROGBITS),   CASE_ENT(SHT_NOTE),
    CASE_ENT(SHT_NOBITS),     CASE_ENT(SHT_INIT_ARRAY),
    CASE_ENT(SHT_FINI_ARRAY), CASE_ENT(SHT_PREINIT_ARRAY),
};
static const NamedConstant sectionFlags[] = {
    CASE_ENT(SHF_WRITE),        CASE_ENT(SHF_ALLOC),
    CASE_ENT(SHF_EXECINSTR),    CASE_ENT(SHF_MERGE),
    CASE_ENT(SHF_STRINGS),      CASE_ENT(SHF_INFO_LINK),
    CASE_ENT(SHF_LINK_ORDER),   CASE_ENT(SHF_OS_NONCONFORMING),
    CASE_ENT(SHF_GROUP),        CASE_ENT(SHF_TLS),
    CASE_ENT(SHF_COMPRESSED),   CASE_ENT(SHF_EXCLUDE),
    CASE_ENT(SHF_ARM_PURECODE), CASE_ENT(SHF_AARCH64_PURECODE),
};
static const NamedConstant phdrTypes[] = {
    CASE_ENT(PT_NULL),
    CASE_ENT(PT_LOAD),
    CASE_ENT(PT_DYNAMIC),
    CASE_ENT(PT_INTERP),
    CASE_ENT(PT_NOTE),
    CASE_ENT(PT_SHLIB),
    CASE_ENT(PT_PHDR),
    CASE_ENT(PT_TLS),
    CASE_ENT(PT_GNU_EH_FRAME),
    CASE_ENT(PT_GNU_STACK),
    CASE_ENT(PT_GNU_RELRO),
    CASE_ENT(PT_OPENBSD_MUTABLE),
    CASE_ENT(PT_OPENBSD_RANDOMIZE),
    CASE_ENT(PT_OPENBSD_SYSCALLS),
    CASE_ENT(PT_OPENBSD_WXNEEDED),
    CASE_ENT(PT_OPENBSD_BOOTDATA),
};
#undef CASE_ENT

static std::optional<uint64_t> findConstant(ArrayRef<NamedConstant> table,
                                            StringRef name) {
  for (const NamedConstant &e : table)
    if (e.first == name)
      return e.second;
  return std::nullopt;
}

// Tries to read an output section directive: "(NOLOAD)", "(COPY)", "(INFO)",
// "(OVERLAY)" or "(TYPE=<value>)".
bool ScriptParser::readSectionDirective(OutputSectionDesc *cmd, StringRef tok) {
  if (tok != "NOLOAD" && tok != "COPY" && tok != "INFO" && tok != "OVERLAY" &&
      tok != "TYPE")
    return false;

  if (consume("NOLOAD")) {
    cmd->type = SHT_NOBITS;
    cmd->typeIsSet = true;
  } else if (consume("TYPE")) {
    expect("=");
    StringRef value = peek();
    if (auto type = findConstant(sectionTypes, value)) {
      // The value is a recognized literal SHT_*.
      cmd->type = *type;
      skip();
    } else if (value.starts_with("SHT_")) {
      setError("unknown section type " + value);
    } else {
      // Otherwise, read an expression.
      cmd->type = readExpr()(ctx).getValue();
    }
    cmd->typeIsSet = true;
  } else {
    skip(); // This is "COPY", "INFO" or "OVERLAY".
    cmd->nonAlloc = true;
  }
  expect(")");
  return true;
}

// Reads the address and the directive after an output section name. Not
// LL(1): "(" starts either an address expression or a directive.
void ScriptParser::readSectionAddressType(OutputSectionDesc *cmd) {
  if (consume("(")) {
    // Temporarily set lexState to support TYPE=<value> without spaces.
    SaveAndRestore saved(lexState, State::Expr);
    if (readSectionDirective(cmd, peek()))
      return;
    cmd->addrExpr = readExpr();
    expect(")");
  } else {
    cmd->addrExpr = readExpr();
  }

  if (consume("(")) {
    SaveAndRestore saved(lexState, State::Expr);
    StringRef tok = peek();
    if (!readSectionDirective(cmd, tok))
      setError("unknown section directive: " + tok);
  }
}

Expr ScriptParser::checkAlignment(Expr e, StringRef loc) {
  ExprNode *n = makeExpr(ExprNode::CheckAlignment, e);
  n->loc = loc;
  return n;
}

OutputSectionDesc *ScriptParser::readOverlaySectionDescription() {
  OutputSectionDesc *osd =
      ctx.script->createOutputSection(readName(), getLocation());
  osd->inOverlay = true;
  expect("{");
  while (auto tok = till("}"))
    readOutputSectionStmt(*osd, tok);
  osd->phdrs = readOutputSectionPhdrs();
  return osd;
}

OutputSectionDesc *
ScriptParser::readOutputSectionDescription(StringRef outSec) {
  OutputSectionDesc *osec =
      ctx.script->createOutputSection(unquote(outSec), getLocation());
  // Maybe relro. Will reset to false if DATA_SEGMENT_RELRO_END is absent.
  osec->relro = ctx.script->seenDataAlign && !ctx.script->seenRelroEnd;

  size_t symbolsReferenced = ctx.script->referencedSymbols.size();

  if (peek() != ":")
    readSectionAddressType(osec);
  expect(":");

  StringRef location = getLocation();
  if (consume("AT"))
    osec->lmaExpr = readParenExpr();
  if (consume("ALIGN"))
    osec->alignExpr = checkAlignment(readParenExpr(), location);
  if (consume("SUBALIGN"))
    osec->subalignExpr = checkAlignment(readParenExpr(), location);

  // Parse constraints.
  if (consume("ONLY_IF_RO"))
    osec->constraint = ConstraintKind::ReadOnly;
  if (consume("ONLY_IF_RW"))
    osec->constraint = ConstraintKind::ReadWrite;
  expect("{");

  while (auto tok = till("}"))
    readOutputSectionStmt(*osec, tok);

  if (consume(">"))
    osec->memoryRegionName = readName();

  if (consume("AT")) {
    expect(">");
    osec->lmaRegionName = readName();
  }

  if (osec->lmaExpr && !osec->lmaRegionName.empty())
    ErrAlways(ctx) << "section can't have both LMA and a load region";

  osec->phdrs = readOutputSectionPhdrs();

  if (peek() == "=" || peek().starts_with("=")) {
    lexState = State::Expr;
    consume("=");
    osec->filler = readFill();
    lexState = State::Script;
  }

  // Consume optional comma following output section command.
  consume(",");

  if (ctx.script->referencedSymbols.size() > symbolsReferenced)
    osec->expressionsUseSymbols = true;
  return osec;
}

void ScriptParser::readOutputSectionStmt(OutputSectionDesc &osec,
                                         StringRef tok) {
  if (tok == ";") {
    // Empty commands are allowed. Do nothing here.
  } else if (SymbolAssignment *assign = readAssignment(tok)) {
    osec.commands.push_back(assign);
  } else if (ByteCommand *data = readByteCommand(tok)) {
    osec.commands.push_back(data);
  } else if (tok == "CONSTRUCTORS") {
    // CONSTRUCTORS is a keyword to make the linker recognize C++ ctors/dtors
    // by name. This is for very old file formats; for ELF, ignore it.
  } else if (tok == "FILL") {
    // We handle the FILL command as an alias for =fillexp section attribute,
    // which is different from what GNU linkers do.
    if (peek() != "(")
      setError("( expected, but got " + peek());
    osec.filler = readFill();
  } else if (tok == "SORT") {
    readSort();
  } else if (tok == "INCLUDE") {
    readInclude([&](StringRef t) { readOutputSectionStmt(osec, t); });
  } else if (tok == "(" || tok == ")") {
    setError("expected filename pattern");
  } else if (peek() == "(") {
    osec.commands.push_back(readInputSectionDescription(tok));
  } else {
    // A file name without an input section description: all sections of the
    // file are included.
    auto *isd = make<InputSectionDescription>(tok);
    SectionPattern pat({}, StringMatcher(SingleStringMatcher("*")));
    isd->sectionPatterns = saveArray(ArrayRef<SectionPattern>(&pat, 1));
    osec.commands.push_back(isd);
  }
}

// Reads `=<fillexp>`, one primary, as a 32-bit big-endian value (as gold;
// bfd takes a hex string of any size). An operator needs parentheses.
std::array<uint8_t, 4> ScriptParser::readFill() {
  uint64_t value = readPrimary()(ctx).val;
  if (value > UINT32_MAX)
    setError("filler expression result does not fit 32-bit: 0x" +
             utohexstr(value, /*lowerCase=*/true));

  return {uint8_t(value >> 24), uint8_t(value >> 16), uint8_t(value >> 8),
          uint8_t(value)};
}

SymbolAssignment *ScriptParser::readProvideHidden(bool provide, bool hidden) {
  expect("(");
  StringRef name = readName(), eq = peek();
  if (eq != "=") {
    setError("= expected, but got " + next());
    while (till(")"))
      ;
    return nullptr;
  }
  SaveAndRestore saveActiveProvideSym(activeProvideSym, activeProvideSym);
  if (provide)
    activeProvideSym = name;
  SymbolAssignment *cmd = readSymbolAssignment(name);
  cmd->provide = provide;
  cmd->hidden = hidden;
  expect(")");
  return cmd;
}

// Replace whitespace sequence (including \n) with one single space. The output
// is used by -Map.
static void squeezeSpaces(std::string &str) {
  char prev = '\0';
  auto it = str.begin();
  for (char c : str)
    if (!isSpace(c) || (c = ' ') != prev)
      *it++ = prev = c;
  str.erase(it, str.end());
}

SymbolAssignment *ScriptParser::readAssignment(StringRef tok) {
  // Assert expression returns Dot, so this is equal to ".=."
  if (tok == "ASSERT")
    return make<SymbolAssignment>(".", readAssert(), 0, getLocation());

  const char *oldS = prevTok.data();
  SymbolAssignment *cmd = nullptr;
  bool savedSeenRelroEnd = ctx.script->seenRelroEnd;
  const StringRef op = peek();
  {
    SaveAndRestore saved(lexState, State::Expr);
    if (op.starts_with("=")) {
      // Support = followed by an expression without whitespace.
      cmd = readSymbolAssignment(unquote(tok));
    } else if ((op.size() == 2 && op[1] == '=' && strchr("+-*/&^|", op[0])) ||
               op == "<<=" || op == ">>=") {
      cmd = readSymbolAssignment(unquote(tok));
    } else if (tok == "PROVIDE") {
      cmd = readProvideHidden(true, false);
    } else if (tok == "HIDDEN") {
      cmd = readProvideHidden(false, true);
    } else if (tok == "PROVIDE_HIDDEN") {
      cmd = readProvideHidden(true, true);
    }
  }

  if (cmd) {
    cmd->dataSegmentRelroEnd = !savedSeenRelroEnd && ctx.script->seenRelroEnd;
    std::string commandString = StringRef(oldS, curTok.data() - oldS).str();
    squeezeSpaces(commandString);
    cmd->commandString = ctx.saver.save(commandString);
    expect(";");
  }
  return cmd;
}

StringRef ScriptParser::readName() { return unquote(next()); }

SymbolAssignment *ScriptParser::readSymbolAssignment(StringRef name) {
  StringRef op = next();
  const Operator binary = getOperator(op.drop_back());
  // Note: GNU ld does not support %=.
  if (op != "=" && binary.prec < 0)
    setError("= expected, but got " + op);
  Expr e = readExpr();
  if (op != "=") {
    ExprNode *n = makeExpr(ExprNode::Compound, e);
    n->name = name;
    n->op = binary.kind;
    n->loc = getLocation();
    e = n;
  }
  return make<SymbolAssignment>(name, e, ctx.script->scriptSymOrderCounter++,
                                getLocation());
}

// This is an operator-precedence parser to parse a linker
// script expression.
Expr ScriptParser::readExpr() {
  if (atEOF())
    return constant(0);
  // Our lexer is context-aware. Set the in-expression bit so that
  // they apply different tokenization rules.
  SaveAndRestore saved(lexState, State::Expr);
  Expr e = readExpr1(readPrimary(), 0);
  return e;
}

// This is a part of the operator-precedence parser. This function
// assumes that the remaining token stream starts with an operator.
Expr ScriptParser::readExpr1(Expr lhs, int minPrec) {
  while (!atEOF() && !errCount(ctx)) {
    // Read an operator and an expression.
    const Operator op1 = getOperator(peek());
    if (op1.prec < minPrec)
      break;
    skip();
    if (op1.kind == ExprNode::Ternary)
      return readTernary(lhs);
    Expr rhs = readPrimary();

    // Evaluate the remaining part of the expression first if the
    // next operator has greater precedence than the previous one.
    while (!atEOF()) {
      const int prec2 = getOperator(peek()).prec;
      if (prec2 <= op1.prec)
        break;
      rhs = readExpr1(rhs, prec2);
    }

    ExprNode *n = makeExpr(op1.kind, lhs, rhs);
    n->loc = getLocation();
    lhs = n;
  }
  return lhs;
}

Expr ScriptParser::getPageSize() {
  ExprNode *n = makeExpr(ExprNode::CommonPageSize);
  n->loc = getLocation();
  return n;
}

Expr ScriptParser::readConstant() {
  StringRef s = readParenName();
  if (s == "COMMONPAGESIZE")
    return getPageSize();
  if (s == "MAXPAGESIZE")
    return makeExpr(ExprNode::MaxPageSize);
  setError("unknown constant: " + s);
  return constant(0);
}

// Parses tok as an integer: hexadecimal with a "0x" prefix or an "H" suffix,
// else decimal, which may have a "K" (Ki) or "M" (Mi) suffix.
static std::optional<uint64_t> parseInt(StringRef tok) {
  // llvm::to_integer: the whole string must be a number in this radix.
  auto parse = [](StringRef s, unsigned radix,
                  uint64_t scale = 1) -> std::optional<uint64_t> {
    unsigned long long val;
    if (getAsUnsignedInteger(s, radix, val))
      return std::nullopt;
    return val * scale;
  };
  if (tok.starts_with_insensitive("0x"))
    return parse(tok.substr(2), 16);
  if (tok.ends_with_insensitive("H"))
    return parse(tok.drop_back(), 16);
  if (tok.ends_with_insensitive("K"))
    return parse(tok.drop_back(), 10, 1024);
  if (tok.ends_with_insensitive("M"))
    return parse(tok.drop_back(), 10, 1024 * 1024);
  return parse(tok, 10);
}

ByteCommand *ScriptParser::readByteCommand(StringRef tok) {
  int size = tok == "BYTE"    ? 1
             : tok == "SHORT" ? 2
             : tok == "LONG"  ? 4
             : tok == "QUAD"  ? 8
                              : -1;
  if (size == -1)
    return nullptr;

  const char *oldS = prevTok.data();
  Expr e = readParenExpr();
  std::string commandString = StringRef(oldS, curBuf.s.data() - oldS).str();
  squeezeSpaces(commandString);
  return make<ByteCommand>(e, size, ctx.saver.save(commandString));
}

static std::optional<uint64_t> parseFlag(StringRef tok) {
  if (std::optional<uint64_t> asInt = parseInt(tok))
    return asInt;
  return findConstant(sectionFlags, tok);
}

// Reads INPUT_SECTION_FLAGS's `(flag & flag ...)`: a flag is a name or a
// number, and a leading ! makes it a flag the section must not have.
std::pair<uint64_t, uint64_t> ScriptParser::readInputSectionFlags() {
  uint64_t withFlags = 0;
  uint64_t withoutFlags = 0;
  expect("(");
  while (!errCount(ctx)) {
    StringRef tok = readName();
    bool without = tok.consume_front("!");
    if (std::optional<uint64_t> flag = parseFlag(tok)) {
      if (without)
        withoutFlags |= *flag;
      else
        withFlags |= *flag;
    } else {
      setError("unrecognised flag: " + tok);
    }
    if (consume(")"))
      break;
    if (!consume("&")) {
      next();
      setError("expected & or )");
    }
  }
  return std::make_pair(withFlags, withoutFlags);
}

StringRef ScriptParser::readParenName() {
  expect("(");
  auto saved = std::exchange(lexState, State::Script);
  StringRef name = readName();
  lexState = saved;
  expect(")");
  return name;
}

static bool isValidSymbolName(StringRef s) {
  auto valid = [](char c) {
    return isAlnum(c) || c == '$' || c == '.' || c == '_';
  };
  return !s.empty() && !isDigit(s[0]) && all_of(s, valid);
}

Expr ScriptParser::readPrimary() {
  if (peek() == "(")
    return readParenExpr();

  if (consume("~"))
    return makeExpr(ExprNode::BitNot, readPrimary());
  if (consume("!"))
    return makeExpr(ExprNode::LogNot, readPrimary());
  if (consume("-"))
    return makeExpr(ExprNode::Neg, readPrimary());
  if (consume("+"))
    return readPrimary();

  StringRef tok = next();
  StringRef location = getLocation();

  // Built-in functions are parsed here.
  // https://sourceware.org/binutils/docs/ld/Builtin-Functions.html.
  auto sectionExpr = [&](ExprNode::Kind kind) {
    ExprNode *n =
        makeExpr(kind, ctx.script->getOrCreateOutputSection(readParenName()));
    n->loc = location;
    return n;
  };
  if (tok == "ABSOLUTE")
    return makeExpr(ExprNode::Absolute, readParenExpr());
  if (tok == "ADDR") {
    ExprNode *n = sectionExpr(ExprNode::Addr);
    n->osd->usedInExpression = true;
    return n;
  }
  if (tok == "ALIGN") {
    expect("(");
    Expr e = readExpr();
    if (consume(")"))
      return makeExpr(ExprNode::AlignDot, checkAlignment(e, location));
    expect(",");
    Expr e2 = checkAlignment(readExpr(), location);
    expect(")");
    return makeExpr(ExprNode::AlignExpr, e, e2);
  }
  if (tok == "ALIGNOF")
    return sectionExpr(ExprNode::Alignof);
  if (tok == "ASSERT")
    return readAssert();
  if (tok == "CONSTANT")
    return readConstant();
  if (tok == "DATA_SEGMENT_ALIGN") {
    expect("(");
    Expr e = readExpr();
    expect(",");
    readExpr();
    expect(")");
    ctx.script->seenDataAlign = true;
    return makeExpr(ExprNode::DataSegmentAlign, e);
  }
  if (tok == "DATA_SEGMENT_END") {
    expect("(");
    expect(".");
    expect(")");
    return makeExpr(ExprNode::Dot);
  }
  if (tok == "DATA_SEGMENT_RELRO_END") {
    // GNU ld places the relro end with its arguments. lld ignores them and
    // aligns dot to the next page boundary.
    expect("(");
    readExpr();
    expect(",");
    readExpr();
    expect(")");
    ctx.script->seenRelroEnd = true;
    return makeExpr(ExprNode::DataSegmentRelroEnd);
  }
  if (tok == "DEFINED") {
    ExprNode *n = makeExpr(ExprNode::Defined);
    n->name = readParenName();
    n->order = ctx.script->scriptSymOrderCounter++;
    return n;
  }
  if (tok == "LOADADDR") {
    ExprNode *n = sectionExpr(ExprNode::Loadaddr);
    n->osd->usedInExpression = true;
    return n;
  }
  if (tok == "LOG2CEIL")
    return makeExpr(ExprNode::Log2Ceil, readParenExpr());
  if (tok == "MAX" || tok == "MIN") {
    expect("(");
    Expr a = readExpr();
    expect(",");
    Expr b = readExpr();
    expect(")");
    return makeExpr(tok == "MIN" ? ExprNode::Min : ExprNode::Max, a, b);
  }
  if (tok == "LENGTH" || tok == "ORIGIN") {
    StringRef name = readParenName();
    MemoryRegion *mr = ctx.script->memoryRegions.lookup(name);
    if (!mr) {
      setError("memory region not defined: " + name);
      return constant(0);
    }
    return tok == "LENGTH" ? mr->length : mr->origin;
  }
  if (tok == "SEGMENT_START") {
    expect("(");
    skip();
    expect(",");
    Expr e = readExpr();
    expect(")");
    return e;
  }
  // Linker script does not create an output section if its content is empty.
  // We want to allow SIZEOF(.foo) where .foo is such a section.
  if (tok == "SIZEOF")
    return sectionExpr(ExprNode::Sizeof);
  if (tok == "SIZEOF_HEADERS")
    return makeExpr(ExprNode::SizeofHeaders);

  // Tok is a literal number.
  if (tok != ".") {
    if (std::optional<uint64_t> val = parseInt(tok))
      return constant(*val);

    // Tok is a symbol name.
    if (tok.starts_with("\""))
      tok = unquote(tok);
    else if (!isValidSymbolName(tok))
      setError("malformed number: " + tok);
    if (activeProvideSym)
      ctx.script->provideMap[*activeProvideSym].push_back(tok);
    else
      ctx.script->referencedSymbols.push_back(tok);
  }
  // Tok is the dot or a symbol name.
  ExprNode *n = makeExpr(ExprNode::Symbol);
  n->name = tok;
  n->loc = location;
  return n;
}

Expr ScriptParser::readTernary(Expr cond) {
  Expr l = readExpr();
  expect(":");
  Expr r = readExpr();
  ExprNode *n = makeExpr(ExprNode::Ternary, l, r);
  n->cond = cond;
  return n;
}

Expr ScriptParser::readParenExpr() {
  expect("(");
  Expr e = readExpr();
  expect(")");
  return e;
}

ArenaVec<StringRef> ScriptParser::readOutputSectionPhdrs() {
  ArenaVec<StringRef> phdrs;
  while (!errCount(ctx) && peek().starts_with(":")) {
    StringRef tok = next();
    phdrs.push_back((tok.size() == 1) ? readName() : tok.substr(1));
  }
  return phdrs;
}

// Read a program header type name. The next token must be a
// name of a program header type or a constant (e.g. "0x3").
unsigned ScriptParser::readPhdrType() {
  StringRef tok = next();
  if (std::optional<uint64_t> val = parseInt(tok))
    return *val;

  if (std::optional<uint64_t> type = findConstant(phdrTypes, tok))
    return *type;
  setError("invalid program header type: " + tok);
  return PT_NULL;
}

// Reads an anonymous version declaration.
void ScriptParser::readAnonymousDeclaration() {
  auto [locals, globals] = readSymbols();
  for (const SymbolVersion &pat : locals)
    ctx.arg.versionDefinitions[VER_NDX_LOCAL].localPatterns.push_back(pat);
  for (const SymbolVersion &pat : globals)
    ctx.arg.versionDefinitions[VER_NDX_GLOBAL].nonLocalPatterns.push_back(pat);

  expect(";");
}

// Reads a non-anonymous version definition,
// e.g. "VerStr { global: foo; bar; local: *; };".
void ScriptParser::readVersionDeclaration(StringRef verStr) {
  // Read a symbol list.
  auto [locals, globals] = readSymbols();

  // Create a new version definition and add that to the global symbols.
  VersionDefinition ver;
  ver.name = verStr;
  ver.nonLocalPatterns = std::move(globals);
  ver.localPatterns = std::move(locals);
  ver.id = ctx.arg.versionDefinitions.size();
  ctx.arg.versionDefinitions.push_back(ver);

  // Each version may have a parent version.
  if (next() != ";")
    expect(";");
}

// Reads a list of symbols, e.g. "{ global: foo; bar; local: *; };".
std::pair<SmallVector<SymbolVersion, 0>, SmallVector<SymbolVersion, 0>>
ScriptParser::readSymbols() {
  SmallVector<SymbolVersion, 0> locals;
  SmallVector<SymbolVersion, 0> globals;
  SmallVector<SymbolVersion, 0> *v = &globals;

  while (auto tok = till("}")) {
    if (tok == "extern") {
      SmallVector<SymbolVersion, 0> ext = readVersionExtern();
      v->insert(v->end(), ext.begin(), ext.end());
    } else {
      if (tok == "local" && consume(":")) {
        v = &locals;
        continue;
      }
      if (tok == "global" && consume(":")) {
        v = &globals;
        continue;
      }
      v->push_back({unquote(tok), false, hasWildcard(tok)});
    }
    expect(";");
  }
  return {locals, globals};
}

// Reads an "extern C++" directive, e.g., "extern "C++" { ns::*; "f(int,
// double)"; };" The last semicolon is optional.
SmallVector<SymbolVersion, 0> ScriptParser::readVersionExtern() {
  StringRef tok = next();
  bool isCXX = tok == "\"C++\"";
  if (!isCXX && tok != "\"C\"")
    setError("Unknown language");
  expect("{");

  SmallVector<SymbolVersion, 0> ret;
  while (auto tok = till("}")) {
    ret.push_back(
        {unquote(tok), isCXX, !tok.str.starts_with("\"") && hasWildcard(tok)});
    if (consume("}"))
      return ret;
    expect(";");
  }
  return ret;
}

Expr ScriptParser::readMemoryAssignment(StringRef s1, StringRef s2,
                                        StringRef s3) {
  if (!consume(s1) && !consume(s2) && !consume(s3)) {
    setError("expected one of: " + s1 + ", " + s2 + ", or " + s3);
    return constant(0);
  }
  expect("=");
  return readExpr();
}

// MEMORY { name [(attr)] : ORIGIN = origin, LENGTH = len ... }
// https://sourceware.org/binutils/docs/ld/MEMORY.html
void ScriptParser::readMemory() {
  expect("{");
  while (auto tok = till("}"))
    readMemoryStmt(tok);
}

void ScriptParser::readMemoryStmt(StringRef tok) {
  if (tok == "INCLUDE") {
    readInclude([&](StringRef t) { readMemoryStmt(t); });
    return;
  }

  auto *mr = make<MemoryRegion>();
  mr->name = tok;
  if (consume("(")) {
    readMemoryAttributes(*mr);
    expect(")");
  }
  expect(":");

  mr->origin = readMemoryAssignment("ORIGIN", "org", "o");
  expect(",");
  mr->length = readMemoryAssignment("LENGTH", "len", "l");

  // Add the memory region to the region map.
  if (!ctx.script->memoryRegions.try_emplace(tok, mr).second)
    setError("region '" + tok + "' already defined");
}

// Reads the attributes of a memory region. They select the region for an
// output section that names none.
void ScriptParser::readMemoryAttributes(MemoryRegion &mr) {
  bool invert = false;

  for (char c : next().lower()) {
    if (c == '!') {
      invert = !invert;
      std::swap(mr.flags, mr.negFlags);
      std::swap(mr.invFlags, mr.negInvFlags);
      continue;
    }
    if (c == 'w')
      mr.flags |= SHF_WRITE;
    else if (c == 'x')
      mr.flags |= SHF_EXECINSTR;
    else if (c == 'a')
      mr.flags |= SHF_ALLOC;
    else if (c == 'r')
      mr.invFlags |= SHF_WRITE;
    else
      setError("invalid memory region attribute");
  }

  if (invert) {
    std::swap(mr.flags, mr.negFlags);
    std::swap(mr.invFlags, mr.negInvFlags);
  }
}

void elf::readLinkerScript(Ctx &ctx, MemoryBufferRef mb) {
  TimeTraceScope timeScope("Read linker script", mb.getBufferIdentifier());
  ScriptParser(ctx, mb).readLinkerScript();
}

void elf::readVersionScript(Ctx &ctx, MemoryBufferRef mb) {
  TimeTraceScope timeScope("Read version script", mb.getBufferIdentifier());
  ScriptParser(ctx, mb).readVersionScript();
}

void elf::readDynamicList(Ctx &ctx, MemoryBufferRef mb) {
  TimeTraceScope timeScope("Read dynamic list", mb.getBufferIdentifier());
  ScriptParser(ctx, mb).readDynamicList();
}

void elf::readDefsym(Ctx &ctx, MemoryBufferRef mb) {
  ScriptParser(ctx, mb).readDefsym();
}
