//===- ScriptDump.cpp - print what src/ScriptParser.cpp reads -------------===//

// Parses a linker script, version script, dynamic list or --defsym argument
// without linking and prints the AST. unittests/script-compare.py drives it.

#include "InputFiles.h"
#include "LinkerScript.h"
#include "ScriptParser.h"
#include "SymbolTable.h"
#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

using namespace lld;

using namespace lld::elf;
using namespace llvm::ELF;

namespace {
std::string out;

void print(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void print(const char *fmt, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  out.append(buf, std::min<size_t>(n, sizeof(buf) - 1));
}

void put(StringRef s) { out.append(s.data(), s.size()); }

void printList(const char *label, ArrayRef<StringRef> names) {
  print(" %s=[", label);
  for (size_t i = 0; i != names.size(); ++i) {
    if (i)
      print(" ");
    put(names[i]);
  }
  print("]");
}

void printList(const char *label, const StringMatcher &m) {
  SmallVector<StringRef, 0> names;
  for (const SingleStringMatcher &pat : m.getPatterns())
    names.push_back(pat.str());
  printList(label, names);
}

const char *const exprNames[] = {
    "const",
    "sym",
    "+",
    "-",
    "*",
    "/",
    "%",
    "<<",
    ">>",
    "<",
    ">",
    ">=",
    "<=",
    "==",
    "!=",
    "||",
    "&&",
    "&",
    "^",
    "|",
    "~",
    "!",
    "neg",
    "?:",
    "compound",
    "ABSOLUTE",
    "ADDR",
    "ALIGN",
    "ALIGN2",
    "ALIGNOF",
    "ASSERT",
    "checkAlignment",
    "COMMONPAGESIZE",
    "MAXPAGESIZE",
    "DATA_SEGMENT_ALIGN",
    "DATA_SEGMENT_RELRO_END",
    "DEFINED",
    "dot",
    "LOADADDR",
    "LOG2CEIL",
    "MAX",
    "MIN",
    "SIZEOF",
    "SIZEOF_HEADERS",
};
static_assert(std::size(exprNames) == ExprNode::SizeofHeaders + 1);

void printExpr(Expr e) {
  if (!e) {
    print("<null>");
    return;
  }
  const ExprNode &n = *e.node;
  if (n.kind == ExprNode::Constant) {
    print("0x%" PRIx64, n.val);
    return;
  }
  if (n.kind == ExprNode::Symbol) {
    put(n.name);
    return;
  }
  print("(");
  put(exprNames[n.kind]);
  if (n.op)
    print(" %s=", exprNames[n.op]);
  if (!n.name.empty()) {
    print(" ");
    put(n.name);
  }
  if (n.osd) {
    print(" ");
    put(n.osd->name);
  }
  if (n.order)
    print(" order=%u", n.order);
  for (Expr sub : {n.cond, n.l, n.r}) {
    if (!sub)
      continue;
    print(" ");
    printExpr(sub);
  }
  if (!n.loc.empty()) {
    print(" @");
    put(n.loc);
  }
  print(")");
}

void printExprField(const char *label, Expr e) {
  if (!e)
    return;
  print(" %s=", label);
  printExpr(e);
}

const char *sortName(SortSectionPolicy p) {
  static const char *const names[] = {"Default", "None",     "Alignment",
                                      "Name",    "Priority", "Reverse"};
  return names[int(p)];
}

void printCommand(const SectionCommand *cmd, int indent, const LinkerScript &s);

void printInput(const InputSectionDescription &isd, int indent,
                const LinkerScript &s) {
  print("%*sinput file=", indent, "");
  put(isd.filePat.str());
  static const char *const matchTypes[] = {"", " wholeArchive",
                                           " archivesExcluded"};
  put(matchTypes[int(isd.matchType)]);
  if (!isd.classRef.empty()) {
    print(" class=");
    put(isd.classRef);
  }
  if (is_contained(s.keptSections, &isd))
    print(" keep");
  if (isd.withFlags || isd.withoutFlags)
    print(" withFlags=0x%" PRIx64 " withoutFlags=0x%" PRIx64, isd.withFlags,
          isd.withoutFlags);
  print("\n");
  for (const SectionPattern &pat : isd.sectionPatterns) {
    print("%*spattern", indent + 2, "");
    if (pat.sortOuter != SortSectionPolicy::Default)
      print(" sortOuter=%s", sortName(pat.sortOuter));
    if (pat.sortInner != SortSectionPolicy::Default)
      print(" sortInner=%s", sortName(pat.sortInner));
    printList("sections", pat.sectionPat);
    if (!pat.excludedFilePat.empty())
      printList("excludeFile", pat.excludedFilePat);
    print("\n");
  }
}

void printOutput(const OutputSectionDesc &osd, int indent,
                 const LinkerScript &s) {
  print("%*soutput ", indent, "");
  put(osd.name);
  print(" @");
  put(osd.location);
  printExprField("addr", osd.addrExpr);
  printExprField("lma", osd.lmaExpr);
  printExprField("align", osd.alignExpr);
  printExprField("subalign", osd.subalignExpr);
  if (osd.typeIsSet)
    print(" type=%u", osd.type);
  if (osd.constraint != ConstraintKind::NoConstraint)
    put(osd.constraint == ConstraintKind::ReadOnly ? " ONLY_IF_RO"
                                                   : " ONLY_IF_RW");
  if (!osd.memoryRegionName.empty()) {
    print(" region=");
    put(osd.memoryRegionName);
  }
  if (!osd.lmaRegionName.empty()) {
    print(" lmaRegion=");
    put(osd.lmaRegionName);
  }
  if (!osd.phdrs.empty())
    printList("phdrs", {osd.phdrs.data, osd.phdrs.size});
  if (osd.filler)
    print(" fill=%02x%02x%02x%02x", (*osd.filler)[0], (*osd.filler)[1],
          (*osd.filler)[2], (*osd.filler)[3]);
  for (auto [flag, name] :
       {std::pair(osd.nonAlloc, "nonAlloc"),
        std::pair(osd.expressionsUseSymbols, "expressionsUseSymbols"),
        std::pair(osd.usedInExpression, "usedInExpression"),
        std::pair(osd.inOverlay, "inOverlay"),
        std::pair(osd.firstInOverlay, "firstInOverlay"),
        std::pair(osd.relro, "relro")})
    if (flag)
      print(" %s", name);
  print("\n");
  for (const SectionCommand *cmd : osd.commands)
    printCommand(cmd, indent + 2, s);
}

void printCommand(const SectionCommand *cmd, int indent,
                  const LinkerScript &s) {
  if (auto *assign = dyn_cast<SymbolAssignment>(cmd)) {
    print("%*sassign ", indent, "");
    put(assign->name);
    print(" = ");
    printExpr(assign->expression);
    if (assign->provide)
      print(" provide");
    if (assign->hidden)
      print(" hidden");
    if (assign->dataSegmentRelroEnd)
      print(" dataSegmentRelroEnd");
    print(" order=%u @", assign->symOrder);
    put(assign->location);
    print(" \"");
    put(assign->commandString);
    print("\"\n");
  } else if (auto *osd = dyn_cast<OutputSectionDesc>(cmd)) {
    printOutput(*osd, indent, s);
  } else if (auto *isd = dyn_cast<InputSectionDescription>(cmd)) {
    printInput(*isd, indent, s);
  } else if (auto *data = dyn_cast<ByteCommand>(cmd)) {
    print("%*sbyte size=%u ", indent, "", data->size);
    printExpr(data->expression);
    print(" \"");
    put(data->commandString);
    print("\"\n");
  } else {
    auto *desc = cast<SectionClassDesc>(cmd);
    print("%*sclass ", indent, "");
    put(desc->name);
    print("\n");
    for (const InputSectionDescription *isd : desc->commands)
      printInput(*isd, indent + 2, s);
  }
}

void printVersions(const char *label, ArrayRef<SymbolVersion> pats) {
  for (const SymbolVersion &v : pats) {
    print("  %s ", label);
    put(v.name);
    if (v.isExternCpp)
      print(" extern-c++");
    if (v.hasWildcard)
      print(" wildcard");
    print("\n");
  }
}

void dump(Ctx &ctx) {
  LinkerScript &s = *ctx.script;
  for (const SectionCommand *cmd : s.sectionCommands)
    printCommand(cmd, 0, s);
  if (s.hasSectionsCommand)
    print("hasSectionsCommand\n");
  for (const OutputSectionDesc *osd : s.overwriteSections) {
    print("overwrite\n");
    printOutput(*osd, 2, s);
  }
  for (const InsertCommand &cmd : s.insertCommands) {
    print("insert %s ", cmd.isAfter ? "after" : "before");
    put(cmd.where);
    printList("names", cmd.names);
    print("\n");
  }
  for (auto &[name, mr] : s.memoryRegions) {
    print("region ");
    put(name);
    if (!mr) {
      print(" <null>\n");
      continue;
    }
    if (mr->name != name) {
      print(" alias of ");
      put(mr->name);
    }
    printExprField("origin", mr->origin);
    printExprField("length", mr->length);
    print(" flags=0x%x invFlags=0x%x negFlags=0x%x negInvFlags=0x%x\n",
          mr->flags, mr->invFlags, mr->negFlags, mr->negInvFlags);
  }
  for (const PhdrsCommand &cmd : s.phdrsCommands) {
    print("phdr ");
    put(cmd.name);
    print(" type=0x%x", cmd.type);
    if (cmd.hasFilehdr)
      print(" filehdr");
    if (cmd.hasPhdrs)
      print(" phdrs");
    if (cmd.flags)
      print(" flags=0x%x", *cmd.flags);
    printExprField("lma", cmd.lmaExpr);
    print("\n");
  }
  for (const NoCrossRefCommand &cmd : s.noCrossRefs) {
    put(cmd.toFirst ? "nocrossrefs_to" : "nocrossrefs");
    printList("sections", {cmd.outputSections.data, cmd.outputSections.size});
    print("\n");
  }
  if (!s.referencedSymbols.empty()) {
    print("referenced");
    printList("symbols", s.referencedSymbols);
    print("\n");
  }
  for (auto &[name, refs] : s.provideMap) {
    print("provide ");
    put(name);
    printList("symbols", refs);
    print("\n");
  }
  for (const std::string &msg : s.recordedErrors) {
    print("recorded error: ");
    put(msg);
    print("\n");
  }

  if (!ctx.arg.entry.empty()) {
    print("entry ");
    put(ctx.arg.entry);
    print("\n");
  }
  if (!ctx.arg.outputFile.empty()) {
    print("output ");
    put(ctx.arg.outputFile);
    print("\n");
  }
  if (!ctx.arg.bfdname.empty()) {
    print("format ");
    put(ctx.arg.bfdname);
    print("\n");
  }
  if (!ctx.arg.undefined.empty()) {
    print("extern");
    printList("symbols", ctx.arg.undefined);
    print("\n");
  }
  if (!ctx.arg.searchPaths.empty()) {
    print("search");
    printList("dirs", ctx.arg.searchPaths);
    print("\n");
  }
  for (const VersionDefinition &ver : ctx.arg.versionDefinitions) {
    if (ver.nonLocalPatterns.empty() && ver.localPatterns.empty() && ver.id < 2)
      continue;
    print("version %u ", ver.id);
    put(ver.name);
    print("\n");
    printVersions("global", ver.nonLocalPatterns);
    printVersions("local", ver.localPatterns);
  }
  if (!ctx.arg.dynamicList.empty()) {
    print("dynamic-list\n");
    printVersions("global", ctx.arg.dynamicList);
  }
}

// Offsets where a token of either lexer state may start, and the end.
std::vector<size_t> boundaries(StringRef s) {
  auto cls = [](char c) {
    return isSpace(c)                                       ? 0
           : isAlnum(c) || c == '_' || c == '.' || c == '$' ? 1
                                                            : 2;
  };
  std::vector<size_t> v;
  for (size_t i = 1; i < s.size(); ++i)
    if (cls(s[i]) && (cls(s[i]) == 2 || cls(s[i - 1]) != 1))
      v.push_back(i);
  v.push_back(s.size());
  return v;
}

// Parses one buffer in a fresh context. Returns the number of errors.
uint64_t parse(StringRef kind, StringRef buf, StringRef name, bool show) {
  // readConfigs is not run: the options the parser reads start as zero.
  auto *ctx = new (calloc(1, sizeof(Ctx))) Ctx;
  auto *script = new LinkerScript(*ctx);
  setErrorHandler(&ctx->e);
  ctx->e.exitEarly = false;
  ctx->e.logName = "ld.lld";
  ctx->script = script;
  ctx->symtab = std::make_unique<SymbolTable>(*ctx);
  ctx->arg.versionDefinitions.push_back({"local", VER_NDX_LOCAL, {}, {}});
  ctx->arg.versionDefinitions.push_back({"global", VER_NDX_GLOBAL, {}, {}});
  script->parseOnly = true;

  MemoryBufferRef mb(buf, name);
  if (kind == "script")
    readLinkerScript(*ctx, mb);
  else if (kind == "version")
    readVersionScript(*ctx, mb);
  else if (kind == "dynamic-list")
    readDynamicList(*ctx, mb);
  else
    readDefsym(*ctx, MemoryBufferRef(buf, "--defsym"));
  if (show)
    dump(*ctx);
  ctx->e.flushStreams();
  return ctx->e.errorCount;
}
} // namespace

int main(int argc, char **argv) {
  StringRef kind = "script";
  const char *path = nullptr;
  bool truncate = false, showBoundaries = false;
  size_t prefix = SIZE_MAX;
  for (int i = 1; i < argc; ++i) {
    StringRef a = argv[i];
    if (a.consume_front("--kind="))
      kind = a;
    else if (a == "--truncate")
      truncate = true;
    else if (a == "--boundaries")
      showBoundaries = true;
    else if (a.consume_front("--prefix="))
      prefix = strtoull(a.data(), nullptr, 10);
    else
      path = argv[i];
  }
  if (!path || !is_contained({"script", "version", "dynamic-list", "defsym"},
                             kind.str())) {
    fprintf(stderr, "usage: auld-script-dump [--kind=script|version|"
                    "dynamic-list|defsym] [--truncate|--boundaries|--prefix=N]"
                    " FILE\n");
    return 2;
  }
  MappedFile f = mapFile(path);
  if (f.err) {
    fprintf(stderr, "%s: %s\n", path, errnoMessage(f.err).c_str());
    return 2;
  }
  StringRef buf(f.data, f.size);

  if (showBoundaries) {
    for (size_t b : boundaries(buf))
      printf("%zu\n", b);
    return 0;
  }
  if (!truncate) {
    uint64_t errors = parse(kind, buf.substr(0, prefix), path, true);
    fwrite(out.data(), 1, out.size(), stdout);
    return errors != 0;
  }

  // One child per prefix: a crash or a hang is that child's, and is counted.
  std::vector<size_t> cuts = boundaries(buf);
  unsigned bad = 0;
  for (size_t cut : cuts) {
    pid_t pid = fork();
    if (pid == 0) {
      alarm(5);
      (void)!freopen("/dev/null", "w", stderr);
      // The prefix is copied so that a read past its end is a read past a heap
      // block, which a sanitizer build reports.
      std::string copy(buf.data(), cut);
      parse(kind, copy, path, true);
      _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      ++bad;
      printf("%s: --prefix=%zu: %s %d\n", path, cut,
             WIFSIGNALED(status) ? "signal" : "exit status",
             WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
    }
  }
  printf("%s: %zu prefixes, %u failed\n", path, cuts.size(), bad);
  return bad != 0;
}
