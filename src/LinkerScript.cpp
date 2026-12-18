//===- LinkerScript.cpp - lld/ELF/LinkerScript.cpp without the layout ----===//

// Expression evaluation over the AST and the state the parser fills. The
// engine that executes the script is ScriptEngine.cpp and ScriptSections.cpp.

#include "LinkerScript.h"
#include "OutputSections.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "Target.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

uint64_t ExprValue::getValue() const {
  // Offset -1 of an output section is its end (lld's SectionBase::getOffset).
  if (val == uint64_t(-1) && sec && sec->kind == InputSection::Anchor &&
      sec == sec->parent->anchor(false))
    return alignToPowerOf2(sec->parent->addr + sec->parent->size(), alignment);
  return alignToPowerOf2(getSecAddr() + val, alignment);
}

// The address of a section is parent->addr + outSecOff, anchors included.
uint64_t ExprValue::getSecAddr() const {
  if (!sec)
    return 0;
  return (sec->parent ? sec->parent->addr : 0) + sec->outSecOff;
}

uint64_t ExprValue::getSectionOffset() const {
  return getValue() - getSecAddr();
}

// Some operations only support one non absolute value. Move the
// absolute one to the right hand side for convenience.
static void moveAbsRight(LinkerScript &s, ExprValue &a, ExprValue &b) {
  if (a.sec == nullptr || (a.forceAbsolute && !b.isAbsolute()))
    std::swap(a, b);
  if (!b.isAbsolute())
    s.recordError(a.loc +
                  ": at least one side of the expression must be absolute");
}

static ExprValue add(LinkerScript &s, ExprValue a, ExprValue b) {
  moveAbsRight(s, a, b);
  return {a.sec, a.forceAbsolute, a.getSectionOffset() + b.getValue(), a.loc};
}

static ExprValue sub(ExprValue a, ExprValue b) {
  // The distance between two symbols in sections is absolute.
  if (!a.isAbsolute() && !b.isAbsolute())
    return a.getValue() - b.getValue();
  return {a.sec, false, a.getSectionOffset() - b.getValue(), a.loc};
}

static ExprValue bitAnd(LinkerScript &s, ExprValue a, ExprValue b) {
  moveAbsRight(s, a, b);
  return {a.sec, a.forceAbsolute,
          (a.getValue() & b.getValue()) - a.getSecAddr(), a.loc};
}

static ExprValue bitXor(LinkerScript &s, ExprValue a, ExprValue b) {
  moveAbsRight(s, a, b);
  return {a.sec, a.forceAbsolute,
          (a.getValue() ^ b.getValue()) - a.getSecAddr(), a.loc};
}

static ExprValue bitOr(LinkerScript &s, ExprValue a, ExprValue b) {
  moveAbsRight(s, a, b);
  return {a.sec, a.forceAbsolute,
          (a.getValue() | b.getValue()) - a.getSecAddr(), a.loc};
}

static void checkIfExists(LinkerScript &script, const OutputSectionDesc &osd,
                          StringRef location) {
  if (osd.location.empty() && script.errorOnMissingSection)
    script.recordError(location + ": undefined section " + osd.name);
}

// Operands are evaluated in the order lld's lambdas evaluate theirs: left to
// right, except that `/` and `%` read the divisor first.
ExprValue Expr::operator()(ExprContext &ec) const {
  const ExprNode &n = *node;
  Ctx &ctx = ec.ctx;
  LinkerScript &s = *ctx.script;
  auto lhs = [&] { return n.l(ec).getValue(); };
  auto rhs = [&] { return n.r(ec).getValue(); };

  switch (n.kind) {
  case ExprNode::Constant:
    return n.val;
  case ExprNode::Symbol:
    return ec.getSymbolValue(n.name, n.loc);

  case ExprNode::Add: {
    ExprValue a = n.l(ec);
    return add(s, a, n.r(ec));
  }
  case ExprNode::Sub: {
    ExprValue a = n.l(ec);
    return sub(a, n.r(ec));
  }
  case ExprNode::Mul: {
    uint64_t a = lhs();
    return a * rhs();
  }
  case ExprNode::Div:
    if (uint64_t rv = rhs())
      return lhs() / rv;
    ErrAlways(ctx) << n.loc << ": division by zero";
    return 0;
  case ExprNode::Mod:
    if (uint64_t rv = rhs())
      return lhs() % rv;
    ErrAlways(ctx) << n.loc << ": modulo by zero";
    return 0;
  case ExprNode::Shl: {
    uint64_t a = lhs();
    return a << rhs() % 64;
  }
  case ExprNode::Shr: {
    uint64_t a = lhs();
    return a >> rhs() % 64;
  }
  case ExprNode::Lt: {
    uint64_t a = lhs();
    return a < rhs();
  }
  case ExprNode::Gt: {
    uint64_t a = lhs();
    return a > rhs();
  }
  case ExprNode::Ge: {
    uint64_t a = lhs();
    return a >= rhs();
  }
  case ExprNode::Le: {
    uint64_t a = lhs();
    return a <= rhs();
  }
  case ExprNode::Eq: {
    uint64_t a = lhs();
    return a == rhs();
  }
  case ExprNode::Ne: {
    uint64_t a = lhs();
    return a != rhs();
  }
  case ExprNode::LogOr:
    return lhs() || rhs();
  case ExprNode::LogAnd:
    return lhs() && rhs();
  case ExprNode::BitAnd: {
    ExprValue a = n.l(ec);
    return bitAnd(s, a, n.r(ec));
  }
  case ExprNode::BitXor: {
    ExprValue a = n.l(ec);
    return bitXor(s, a, n.r(ec));
  }
  case ExprNode::BitOr: {
    ExprValue a = n.l(ec);
    return bitOr(s, a, n.r(ec));
  }

  case ExprNode::BitNot:
    return ~lhs();
  case ExprNode::LogNot:
    return !lhs();
  case ExprNode::Neg:
    return -lhs();

  case ExprNode::Ternary:
    return n.cond(ec).getValue() ? n.l(ec) : n.r(ec);

  case ExprNode::Compound: {
    ExprValue sym = ec.getSymbolValue(n.name, n.loc);
    switch (n.op) {
    case '*':
      return sym.getValue() * lhs();
    case '/':
      if (uint64_t rv = lhs())
        return sym.getValue() / rv;
      ErrAlways(ctx) << n.loc << ": division by zero";
      return 0;
    case '+':
      return add(s, sym, n.l(ec));
    case '-':
      return sub(sym, n.l(ec));
    case '<':
      return sym.getValue() << lhs() % 64;
    case '>':
      return sym.getValue() >> lhs() % 64;
    case '&':
      return sym.getValue() & lhs();
    case '^':
      return sym.getValue() ^ lhs();
    default:
      return sym.getValue() | lhs();
    }
  }

  case ExprNode::Absolute: {
    ExprValue i = n.l(ec);
    i.forceAbsolute = true;
    return i;
  }
  case ExprNode::Addr:
    checkIfExists(s, *n.osd, n.loc);
    return ec.getAddr(*n.osd, n.loc);
  case ExprNode::AlignDot: {
    uint64_t dot = ec.getDot();
    return alignToPowerOf2(dot, lhs());
  }
  case ExprNode::AlignExpr: {
    ExprValue v = n.l(ec);
    v.alignment = rhs();
    return v;
  }
  case ExprNode::Alignof:
    checkIfExists(s, *n.osd, n.loc);
    return ec.getAlignment(*n.osd);
  case ExprNode::Assert:
    if (!lhs())
      s.recordError(n.name);
    return ec.getDot();
  case ExprNode::CheckAlignment: {
    uint64_t alignment = std::max<uint64_t>(1, lhs());
    if (!isPowerOf2_64(alignment)) {
      ErrAlways(ctx) << n.loc << ": alignment must be power of 2";
      return 1; // Return a dummy value.
    }
    return alignment;
  }
  case ExprNode::CommonPageSize:
    if (ctx.target)
      return ctx.arg.commonPageSize;
    ErrAlways(ctx) << n.loc << ": unable to calculate page size";
    return 4096; // Return a dummy value.
  case ExprNode::MaxPageSize:
    return ctx.arg.maxPageSize;
  case ExprNode::DataSegmentAlign: {
    uint64_t align = std::max<uint64_t>(1, lhs());
    return (ec.getDot() + align - 1) & -align;
  }
  case ExprNode::DataSegmentRelroEnd:
    return alignToPowerOf2(ec.getDot(), ctx.arg.maxPageSize);
  case ExprNode::Defined: {
    // Return 1 if s is defined. If the definition is only found in a linker
    // script, it must happen before this DEFINED.
    Symbol *sym = ctx.symtab->find(n.name);
    return sym && sym->isDefined() && s.scriptSymOrder.lookup(sym) < n.order;
  }
  case ExprNode::Dot:
    return ec.getDot();
  case ExprNode::Loadaddr:
    checkIfExists(s, *n.osd, n.loc);
    return ec.getLMA(*n.osd);
  case ExprNode::Log2Ceil: {
    // LOG2CEIL(0) is defined to be 0.
    uint64_t v = std::max<uint64_t>(lhs(), 1);
    return 64 - countl_zero(v - 1);
  }
  case ExprNode::Max: {
    uint64_t a = lhs();
    return std::max(a, rhs());
  }
  case ExprNode::Min: {
    uint64_t a = lhs();
    return std::min(a, rhs());
  }
  case ExprNode::Sizeof:
    return ec.getSize(*n.osd);
  case ExprNode::SizeofHeaders:
    return ec.getHeaderSize();

  case ExprNode::OverlayLma: {
    uint64_t lma = ec.getLMA(*n.osd);
    return lma + ec.getSize(*n.osd);
  }
  case ExprNode::OverlayEnd: {
    uint64_t max = 0;
    for (const OutputSectionDesc *osd : n.overlay)
      max = std::max(max, ec.getSize(*osd));
    return lhs() + max;
  }
  }
  return 0;
}

ExprValue ExprContext::getDefinedValue(StringRef name, StringRef loc) {
  if (Symbol *sym = ctx.symtab->find(name)) {
    if (sym->isDefined()) {
      ExprValue v{sym->getSection(), false, sym->value, loc};
      // Retain the original st_type, so that the alias will get the same
      // behavior in relocation processing.
      v.type = sym->type;
      return v;
    }
    if (sym->isShared() && !ctx.script->errorOnMissingSection)
      return {nullptr, false, 0, loc};
  }

  ErrAlways(ctx) << loc << ": symbol not found: " << name;
  return 0;
}

OutputSectionDesc *LinkerScript::createOutputSection(StringRef name,
                                                     StringRef location) {
  OutputSectionDesc *&secRef = nameToOutputSection[name];
  OutputSectionDesc *sec;
  if (secRef && secRef->location.empty()) {
    // There was a forward reference.
    sec = secRef;
  } else {
    sec = make<OutputSectionDesc>(name);
    if (!secRef)
      secRef = sec;
  }
  sec->location = location;
  return sec;
}

OutputSectionDesc *LinkerScript::getOrCreateOutputSection(StringRef name) {
  OutputSectionDesc *&secRef = nameToOutputSection[name];
  if (!secRef)
    secRef = make<OutputSectionDesc>(name);
  return secRef;
}

bool LinkerScript::needsInterpSection() {
  if (phdrsCommands.empty())
    return true;
  for (PhdrsCommand &cmd : phdrsCommands)
    if (cmd.type == PT_INTERP)
      return true;
  return false;
}

void LinkerScript::addScriptReferencedSymbolsToSymTable() {
  // Some symbols (such as __ehdr_start) are defined lazily only when there
  // are undefined symbols for them, so we add these to trigger that logic.
  auto reference = [&ctx = ctx](StringRef name) {
    Symbol *sym = ctx.symtab->addUnusedUndefined(name);
    sym->isUsedInRegularObj = true;
    sym->referenced = true;
  };
  for (StringRef name : referencedSymbols)
    reference(name);

  // Keeps track of references from which PROVIDE symbols have been added to the
  // symbol table.
  DenseSet<StringRef> added;
  SmallVector<const SmallVector<StringRef, 0> *, 0> symRefsVec;
  for (const auto &[name, symRefs] : provideMap)
    if (shouldAddProvideSym(name) && added.insert(name).second)
      symRefsVec.push_back(&symRefs);
  while (symRefsVec.size()) {
    for (StringRef name : *symRefsVec.pop_back_val()) {
      reference(name);
      // Prevent the symbol from being discarded by --gc-sections.
      referencedSymbols.push_back(name);
      auto it = provideMap.find(name);
      if (it != provideMap.end() && shouldAddProvideSym(name) &&
          added.insert(name).second) {
        symRefsVec.push_back(&it->second);
      }
    }
  }
}

bool LinkerScript::shouldAddProvideSym(StringRef symName) {
  // The result must be the same before and after garbage collection, so
  // unusedProvideSyms keeps the answer for a symbol that is demoted later.
  Symbol *sym = ctx.symtab->find(symName);
  if (!sym)
    return false;
  if (sym->isDefined() || sym->isCommon()) {
    unusedProvideSyms.insert(sym);
    return false;
  }
  return !unusedProvideSyms.contains(sym);
}
