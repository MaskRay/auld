//===- LinkerScript.h - port of lld/ELF/LinkerScript.h ---------*- C++ -*-===//

// The linker script AST that ScriptParser builds, under lld's names, and the
// expression evaluator. The engine that lays sections out with it is separate.
#ifndef LLD_ELF_LINKERSCRIPT_H
#define LLD_ELF_LINKERSCRIPT_H

#include "Config.h"
#include "Support/Arena.h"
#include "Support/Glob.h"
#include <array>

namespace lld::elf {
class ExprContext;
class InputFile;
class OutputSection;
class PotentialSpillSection;
struct PhdrEntry;
struct ExprNode;
struct OutputSectionDesc;
struct SectionClassDesc;

// This represents an r-value in the linker script.
struct ExprValue {
  ExprValue(InputSection *sec, bool forceAbsolute, uint64_t val, StringRef loc)
      : sec(sec), val(val), forceAbsolute(forceAbsolute), loc(loc) {}
  ExprValue(uint64_t val) : ExprValue(nullptr, false, val, "") {}

  bool isAbsolute() const { return forceAbsolute || sec == nullptr; }
  uint64_t getValue() const;
  uint64_t getSecAddr() const;
  uint64_t getSectionOffset() const;

  // Null for an absolute value. Where lld has an OutputSection here, this is
  // the output section's start anchor.
  InputSection *sec;

  uint64_t val;
  uint64_t alignment = 1;

  // The original st_type if the expression represents a symbol. Any operation
  // resets type to STT_NOTYPE.
  uint8_t type = llvm::ELF::STT_NOTYPE;

  // True if this expression is enclosed in ABSOLUTE().
  bool forceAbsolute;

  // "file:line" of the token the value comes from, for error messages.
  StringRef loc;
};

// lld's Expr is a std::function<ExprValue()>. Here it is a handle to a tree of
// arena nodes, and a call walks the tree against an ExprContext.
struct Expr {
  Expr() = default;
  Expr(const ExprNode *node) : node(node) {}
  explicit operator bool() const { return node != nullptr; }
  ExprValue operator()(ExprContext &ec) const;

  const ExprNode *node = nullptr;
};

// One node per lambda that lld's ScriptParser creates. A node holds what the
// lambda captures; the comment on each kind names the fields it uses.
struct ExprNode {
  enum Kind : uint8_t {
    Constant, // val
    Symbol,   // name (a symbol or "."), loc

    // l, r. Div and Mod also have loc.
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Shl,
    Shr,
    Lt,
    Gt,
    Ge,
    Le,
    Eq,
    Ne,
    LogOr,
    LogAnd,
    BitAnd,
    BitXor,
    BitOr,

    // l
    BitNot,
    LogNot,
    Neg,

    Ternary,  // cond ? l : r
    Compound, // `name op= l`: op is the operator's first character; loc

    Absolute,            // ABSOLUTE(l)
    Addr,                // ADDR(osd), loc
    AlignDot,            // ALIGN(l): dot aligned to l, a CheckAlignment node
    AlignExpr,           // ALIGN(l, r): r is a CheckAlignment node
    Alignof,             // ALIGNOF(osd), loc
    Assert,              // ASSERT(l, name): name is the message
    CheckAlignment,      // max(1, l), which must be a power of 2; loc
    CommonPageSize,      // CONSTANT(COMMONPAGESIZE), loc
    MaxPageSize,         // CONSTANT(MAXPAGESIZE)
    DataSegmentAlign,    // DATA_SEGMENT_ALIGN(l, ignored)
    DataSegmentRelroEnd, // DATA_SEGMENT_RELRO_END(ignored, ignored)
    Defined,             // DEFINED(name), order
    Dot,                 // DATA_SEGMENT_END(.): the absolute location counter
    Loadaddr,            // LOADADDR(osd), loc
    Log2Ceil,            // LOG2CEIL(l)
    Max,                 // MAX(l, r)
    Min,                 // MIN(l, r)
    Sizeof,              // SIZEOF(osd)
    SizeofHeaders,       // SIZEOF_HEADERS

    OverlayLma, // LMA of an OVERLAY member: the end of osd, its predecessor
    OverlayEnd, // dot after an OVERLAY: l plus the largest size in `overlay`
  };

  ExprNode(Kind kind) : kind(kind) {}

  Kind kind;
  char op = 0;
  // DEFINED: a script definition counts if its symOrder is below this.
  unsigned order = 0;
  uint64_t val = 0;
  Expr cond, l, r;
  StringRef name;
  StringRef loc;
  // Found by name while reading. `location` is empty until the section is
  // described, and stays empty for a name that never is.
  OutputSectionDesc *osd = nullptr;
  ArrayRef<OutputSectionDesc *> overlay;
};

// What an expression reads from the link. The script engine implements it
// over the layout; the parser's own answers as lld does while reading.
class ExprContext {
public:
  explicit ExprContext(Ctx &ctx) : ctx(ctx) {}

  // LinkerScript::getDot: the location counter as an address.
  virtual uint64_t getDot() = 0;
  // LinkerScript::getSymbolValue. "." is the location counter relative to the
  // start anchor of the output section being laid out.
  virtual ExprValue getSymbolValue(StringRef name, StringRef loc) = 0;
  // ADDR: offset 0 from the start anchor of the output section.
  virtual ExprValue getAddr(const OutputSectionDesc &osd, StringRef loc) = 0;
  // LOADADDR: OutputSection::getLMA.
  virtual uint64_t getLMA(const OutputSectionDesc &osd) = 0;
  // SIZEOF and ALIGNOF: OutputSection::size and addralign.
  virtual uint64_t getSize(const OutputSectionDesc &osd) = 0;
  virtual uint64_t getAlignment(const OutputSectionDesc &osd) = 0;
  // SIZEOF_HEADERS: elf::getHeaderSize.
  virtual uint64_t getHeaderSize() = 0;

  Ctx &ctx;

protected:
  // getSymbolValue for a name other than ".": the value of a Defined symbol.
  ExprValue getDefinedValue(StringRef name, StringRef loc);
};

// This enum is used to implement linker script SECTIONS command.
// https://sourceware.org/binutils/docs/ld/SECTIONS.html#SECTIONS
enum SectionsCommandKind {
  AssignmentKind, // . = expr or <sym> = expr
  OutputSectionKind,
  InputSectionKind,
  ByteKind,  // BYTE(expr), SHORT(expr), LONG(expr) or QUAD(expr)
  ClassKind, // CLASS(class_name)
};

struct SectionCommand {
  SectionCommand(int k) : kind(k) {}
  int kind;
};

// This represents ". = <expr>" or "<symbol> = <expr>".
struct SymbolAssignment : SectionCommand {
  SymbolAssignment(StringRef name, Expr e, unsigned symOrder, StringRef loc)
      : SectionCommand(AssignmentKind), name(name), expression(e),
        symOrder(symOrder), location(loc) {}

  static bool classof(const SectionCommand *c) {
    return c->kind == AssignmentKind;
  }

  // The LHS of an expression. Name is either a symbol name or ".".
  StringRef name;
  Symbol *sym = nullptr;

  // The RHS of an expression.
  Expr expression;

  // Command attributes for PROVIDE, HIDDEN and PROVIDE_HIDDEN.
  bool provide = false;
  bool hidden = false;

  // This assignment references DATA_SEGMENT_RELRO_END.
  bool dataSegmentRelroEnd = false;

  unsigned symOrder;

  // Holds file name and line number for error reporting.
  StringRef location;

  // A string representation of this command. We use this for -Map.
  StringRef commandString;

  // Address of this assignment command.
  uint64_t addr = 0;

  // Size of this assignment command. This is usually 0, but if
  // you move '.' this may be greater than 0.
  uint64_t size = 0;
};

// ONLY_IF_RO: the output section is created only if all its input sections
// are read-only. ONLY_IF_RW: only if all are writable.
enum class ConstraintKind { NoConstraint, ReadOnly, ReadWrite };

// A region of target memory, created by the MEMORY command.
struct MemoryRegion {
  MemoryRegion(StringRef name, Expr origin, Expr length, uint32_t flags,
               uint32_t invFlags, uint32_t negFlags, uint32_t negInvFlags)
      : name(name), origin(origin), length(length), flags(flags),
        invFlags(invFlags), negFlags(negFlags), negInvFlags(negInvFlags) {}

  StringRef name;
  Expr origin;
  Expr length;
  // A section can be assigned to the region if any of these ELF section flags
  // are set...
  uint32_t flags;
  // ... or any of these flags are not set.
  // For example, the memory region attribute "r" maps to SHF_WRITE.
  uint32_t invFlags;
  // A section cannot be assigned to the region if any of these ELF section
  // flags are set...
  uint32_t negFlags;
  // ... or any of these flags are not set.
  // For example, the memory region attribute "!r" maps to SHF_WRITE.
  uint32_t negInvFlags;
  uint64_t curPos = 0;

  uint64_t getOrigin(ExprContext &ec) const { return origin(ec).getValue(); }
  uint64_t getLength(ExprContext &ec) const { return length(ec).getValue(); }

  bool compatibleWith(uint32_t secFlags) const {
    if ((secFlags & negFlags) || (~secFlags & negInvFlags))
      return false;
    return (secFlags & flags) || (~secFlags & invFlags);
  }
};

// One group of section patterns of an input section description, with its
// EXCLUDE_FILE patterns and the SORT rules around it.
struct SectionPattern {
  SectionPattern(StringMatcher &&pat1, StringMatcher &&pat2)
      : excludedFilePat(pat1), sectionPat(pat2) {}

  StringMatcher excludedFilePat;
  StringMatcher sectionPat;
  // What the matchers were made from: the file tokens as written (a quoted
  // one is literal) and the section names without their quotes.
  ArrayRef<StringRef> excludedFiles;
  ArrayRef<StringRef> sectionNames;
  SortSectionPolicy sortOuter = SortSectionPolicy::Default;
  SortSectionPolicy sortInner = SortSectionPolicy::Default;

  bool excludesFile(const InputFile &file) const;
};

// `file(patterns)`, `KEEP(...)`, `CLASS(name)` inside an output section or a
// section class: the input sections that one script line places.
struct InputSectionDescription : SectionCommand {
  enum class MatchType { Trivial, WholeArchive, ArchivesExcluded };

  InputSectionDescription(StringRef filePattern = {}, uint64_t withFlags = 0,
                          uint64_t withoutFlags = 0, StringRef classRef = {})
      : SectionCommand(InputSectionKind), filePat(filePattern),
        filePattern(filePattern), classRef(classRef), withFlags(withFlags),
        withoutFlags(withoutFlags) {
    // `archive:` matches every member of an archive and `:file` only files
    // outside archives. matchType says which name filePat applies to.
    if (!filePattern.empty()) {
      if (filePattern.back() == ':') {
        matchType = MatchType::WholeArchive;
        filePat = filePattern.drop_back();
      } else if (filePattern.front() == ':') {
        matchType = MatchType::ArchivesExcluded;
        filePat = filePattern.drop_front();
      }
    }
  }

  static bool classof(const SectionCommand *c) {
    return c->kind == InputSectionKind;
  }

  MatchType matchType = MatchType::Trivial;
  SingleStringMatcher filePat;
  // The token filePat was made from.
  StringRef filePattern;

  // Input sections that matches at least one of SectionPatterns
  // will be associated with this InputSectionDescription.
  ArrayRef<SectionPattern> sectionPatterns;

  // If present, input section matching uses class membership instead of file
  // and section patterns (mutually exclusive).
  StringRef classRef;

  // What the description matched, in output order: one arena array.
  MutableArrayRef<InputSection *> sections;

  // Pure, so that the matcher may call them from any thread.
  bool matchesFile(const InputFile &file) const;

  // SectionPatterns can be filtered with the INPUT_SECTION_FLAGS command.
  uint64_t withFlags;
  uint64_t withoutFlags;
};

// Represents BYTE(), SHORT(), LONG(), or QUAD().
struct ByteCommand : SectionCommand {
  ByteCommand(Expr e, unsigned size, StringRef commandString)
      : SectionCommand(ByteKind), commandString(commandString), expression(e),
        size(size) {}

  static bool classof(const SectionCommand *c) { return c->kind == ByteKind; }

  // Keeps string representing the command. Used for -Map.
  StringRef commandString;

  Expr expression;

  // This is just an offset of this assignment command in the output section.
  unsigned offset = 0;

  // Size of this data command.
  unsigned size;
};

// An output section description. lld's OutputDesc holds an OutputSection;
// this holds the fields the script sets on it, and the engine links `osec`.
struct OutputSectionDesc : SectionCommand {
  explicit OutputSectionDesc(StringRef name)
      : SectionCommand(OutputSectionKind), name(name) {}

  static bool classof(const SectionCommand *c) {
    return c->kind == OutputSectionKind;
  }

  StringRef name;
  // Null while the script is read.
  OutputSection *osec = nullptr;

  Expr addrExpr;
  Expr alignExpr;
  Expr lmaExpr;
  Expr subalignExpr;

  ArenaVec<SectionCommand *> commands;
  ArenaVec<StringRef> phdrs;
  std::optional<std::array<uint8_t, 4>> filler;
  ConstraintKind constraint = ConstraintKind::NoConstraint;
  // "file:line" of the description. Empty if the name is only referenced, by
  // ADDR() and the like.
  StringRef location;
  StringRef memoryRegionName;
  StringRef lmaRegionName;
  // (NOLOAD) and (TYPE=...) set it, with typeIsSet.
  uint32_t type = llvm::ELF::SHT_PROGBITS;
  bool nonAlloc = false;
  bool typeIsSet = false;
  bool expressionsUseSymbols = false;
  bool usedInExpression = false;
  bool inOverlay = false;
  bool firstInOverlay = false;

  // The output section description is specified between DATA_SEGMENT_ALIGN and
  // DATA_RELRO_END.
  bool relro = false;
};
using OutputDesc = OutputSectionDesc;

// CLASS(class_name) { ... }: input sections that output section descriptions
// refer to by name; a later reference takes what did not fit an earlier one.
struct SectionClass {
  StringRef name;
  ArenaVec<InputSectionDescription *> commands;
  bool assigned = false;
};

struct SectionClassDesc : SectionCommand {
  explicit SectionClassDesc(StringRef name) : SectionCommand(ClassKind) {
    sc.name = name;
  }

  static bool classof(const SectionCommand *c) { return c->kind == ClassKind; }

  SectionClass sc;
};

struct InsertCommand {
  ArrayRef<StringRef> names;
  bool isAfter;
  StringRef where;
};

// A NOCROSSREFS/NOCROSSREFS_TO command that prohibits references between
// certain output sections.
struct NoCrossRefCommand {
  ArenaVec<StringRef> outputSections;

  // When true, this describes a NOCROSSREFS_TO command that probits references
  // to the first output section from any of the other sections.
  bool toFirst = false;
};

struct PhdrsCommand {
  StringRef name;
  unsigned type = llvm::ELF::PT_NULL;
  bool hasFilehdr = false;
  bool hasPhdrs = false;
  std::optional<unsigned> flags;
  Expr lmaExpr;
};

class LinkerScript {
  Ctx &ctx;
  DenseMap<StringRef, OutputSectionDesc *> nameToOutputSection;

public:
  LinkerScript(Ctx &ctx) : ctx(ctx) {}

  OutputSectionDesc *createOutputSection(StringRef name, StringRef location);
  OutputSectionDesc *getOrCreateOutputSection(StringRef name);

  bool hasPhdrsCommands() { return !phdrsCommands.empty(); }
  bool needsInterpSection();

  // The layout engine (ScriptEngine.cpp), under lld's names.
  // What assignAddresses carries from one output section to the next.
  struct AddressState {
    OutputSection *outSec = nullptr;
    MemoryRegion *memRegion = nullptr;
    MemoryRegion *lmaRegion = nullptr;
    uint64_t lmaOffset = 0;
    uint64_t tbssAddr = 0;
    uint64_t overlaySize = 0;
  };

  // Decides `active` and creates the evaluation context; once per link.
  void initEngine();
  ExprValue eval(Expr e) { return e(*exprCtx); }
  uint64_t getDot() { return dot; }
  // The output section of a description; made on demand for a name that is
  // only referred to (ADDR(.foo) without a .foo).
  OutputSection *getOutputSection(const OutputSectionDesc &osd);

  // lld's createOutputSection(name, "<internal>") for a new orphan section:
  // a description that expressions refer to by name becomes the orphan's.
  void adoptOrphan(OutputSection *os);

  void declareSymbols();
  // Creates the output sections that SECTIONS describes and fills
  // ctx.sectionCommands; orphans are added later. Matching is parallel.
  void processSectionCommands();
  // Per source of InputSources, per section index: nonzero if a script
  // command claimed the section. Null without input descriptions.
  const uint32_t *claimedSections(size_t source) const {
    return claims.empty() ? nullptr : claims[source];
  }
  // True if a KEEP description names the section. Thread-safe.
  bool shouldKeep(const InputSection *s) const;
  void diagnoseOrphanHandling() const;
  // True if an output section without input sections may be dropped.
  bool isDiscardable(const OutputSection &sec) const;
  // Gives the section the program headers of the one before, or remembers
  // its own for the next.
  static void maybePropagatePhdrs(OutputSection &sec,
                                  ArrayRef<StringRef> &phdrs);
  void processInsertCommands();
  void adjustSectionsAfterSorting();
  void allocateHeaders(SmallVector<std::unique_ptr<PhdrEntry>, 0> &phdrs);
  // Creates program headers as instructed by the PHDRS command.
  SmallVector<std::unique_ptr<PhdrEntry>, 0> createPhdrs();
  // NOCROSSREFS: reports the relocations between the listed sections.
  void checkNoCrossRefs();
  // --print-memory-usage: to stdout.
  void printMemoryUsage();
  // The first output section description named `name`, or null.
  const OutputSectionDesc *findOutputDesc(StringRef name) const;
  void processSymbolAssignments();
  // Returns an output section whose address changed and a script-defined
  // symbol whose section or value changed, or nulls. inputsChanged: an input
  // section's size, alignment or position in its list changed since the
  // previous call; otherwise offsets are kept where nothing moved.
  std::pair<const OutputSection *, const Symbol *>
  assignAddresses(bool inputsChanged = true);
  void checkFinalScriptConditions();

  // Records an error of an assignAddresses pass. The pass runs several times,
  // so the error is reported once, after the last one.
  void recordError(StringRef msg) { recordedErrors.emplace_back(msg.str()); }

  // Adds the symbols the script refers to to the symbol table. Those in a
  // PROVIDE are added only if the PROVIDE defines its symbol.
  void addScriptReferencedSymbolsToSymTable();

  // True if the PROVIDE of symName is to define it: something refers to the
  // symbol and nothing defines it.
  bool shouldAddProvideSym(StringRef symName);

  // SECTIONS command list.
  SmallVector<SectionCommand *, 0> sectionCommands;

  // PHDRS command list.
  SmallVector<PhdrsCommand, 0> phdrsCommands;

  // True if any script command or --defsym takes part in the layout: lld's
  // general path is used where it differs from the script-less one.
  bool active = false;
  bool hasSectionsCommand = false;
  bool seenDataAlign = false;
  bool seenRelroEnd = false;
  bool errorOnMissingSection = false;
  // For tools that only read scripts: INPUT and GROUP open no file.
  bool parseOnly = false;
  SmallVector<std::string, 0> recordedErrors;

  // List of section patterns specified with KEEP commands. They will
  // be kept even if they are unused and --gc-sections is specified.
  SmallVector<InputSectionDescription *, 0> keptSections;

  // A map from memory region name to a memory region descriptor.
  MapVector<StringRef, MemoryRegion *> memoryRegions;

  // The potential spill locations of an input section, in script order.
  struct PotentialSpillList {
    PotentialSpillSection *head, *tail;
  };
  DenseMap<InputSection *, PotentialSpillList> potentialSpillLists;
  // The sections that died as dependents of a /DISCARD/-ed section after an
  // earlier description had placed them: dead to lld, with a parent.
  SmallVector<const InputSection *, 0> deadPlaced;
  // The merged sections take over the spill lists of their first members.
  void inheritSpillLists();
  // Moves sections of overflowed memory regions to their next potential
  // spill location; true if a section moved.
  bool spillSections();
  // Erase any potential spill sections that were not used.
  void erasePotentialSpillSections();

  // The orphan sections in input order, if --orphan-handling reports them.
  SmallVector<const InputSection *, 0> orphanSections;

  // A list of symbols referenced by the script.
  SmallVector<StringRef, 0> referencedSymbols;

  // Used to implement INSERT [AFTER|BEFORE]. Contains output sections that need
  // to be reordered.
  SmallVector<InsertCommand, 0> insertCommands;

  // OutputSections specified by OVERWRITE_SECTIONS.
  SmallVector<OutputSectionDesc *, 0> overwriteSections;

  // NOCROSSREFS(_TO) commands.
  SmallVector<NoCrossRefCommand, 0> noCrossRefs;

  // PROVIDE symbol -> the symbols its expression refers to:
  // PROVIDE(v = a + b) maps v to [a, b].
  MapVector<StringRef, SmallVector<StringRef, 0>> provideMap;
  // Store defined symbols that should ignore PROVIDE commands.
  DenseSet<Symbol *> unusedProvideSyms;

  // CLASS descriptions by name.
  DenseMap<StringRef, SectionClassDesc *> sectionClasses;

  // lld's Ctx::scriptSymOrderCounter and Ctx::scriptSymOrder: the order of
  // symbol assignments and DEFINED(), and each script-defined symbol's order.
  unsigned scriptSymOrderCounter = 1;
  DenseMap<const Symbol *, unsigned> scriptSymOrder;

private:
  void declareSymbol(SymbolAssignment *cmd);
  void addSymbol(SymbolAssignment *cmd);
  void assignSymbol(SymbolAssignment *cmd, bool inSec);
  void setDot(uint64_t val, StringRef loc, bool inSec);
  void expandOutputSection(uint64_t size);
  void expandMemoryRegions(uint64_t size);
  bool assignOffsets(OutputSection *sec);
  bool hasRegionOverflowed(MemoryRegion *mr);
  std::pair<MemoryRegion *, MemoryRegion *>
  findMemoryRegion(OutputSection *sec, MemoryRegion *hint);

  SmallVector<uint32_t *, 0> claims;

  // What `.` is relative to outside an output section (lld's aether).
  OutputSection *aether = nullptr;
  ExprContext *exprCtx = nullptr;
  AddressState *state = nullptr;
  uint64_t dot = 0;
  bool inputsChanged = true;
};
} // namespace lld::elf

#endif
