//===- LinkerScript.cpp - lld/ELF/LinkerScript.cpp without the layout ----===//

// Expression evaluation over the AST and the state the parser fills. The
// engine that executes the script is ScriptEngine.cpp and ScriptSections.cpp.

#include "LinkerScript.h"
#include "OutputSections.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "Target.h"
#include "Writer.h"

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

// The operators that evaluate both operands. Mul to Ne give absolute values.
static ExprValue applyBinary(Ctx &ctx, ExprNode::Kind op, ExprValue a,
                             ExprValue b, StringRef loc) {
  const uint64_t l = a.getValue(), r = b.getValue();
  switch (op) {
  case ExprNode::Add:
    moveAbsRight(*ctx.script, a, b);
    return {a.sec, a.forceAbsolute, a.getSectionOffset() + b.getValue(), a.loc};
  case ExprNode::Sub:
    // The distance between two symbols in sections is absolute.
    if (!a.isAbsolute() && !b.isAbsolute())
      return l - r;
    return {a.sec, false, a.getSectionOffset() - r, a.loc};
  case ExprNode::Mul:
    return l * r;
  case ExprNode::Div:
    if (r)
      return l / r;
    ErrAlways(ctx) << loc << ": division by zero";
    return 0;
  case ExprNode::Mod:
    if (r)
      return l % r;
    ErrAlways(ctx) << loc << ": modulo by zero";
    return 0;
  case ExprNode::Shl:
    return l << r % 64;
  case ExprNode::Shr:
    return l >> r % 64;
  case ExprNode::Lt:
    return l < r;
  case ExprNode::Gt:
    return l > r;
  case ExprNode::Ge:
    return l >= r;
  case ExprNode::Le:
    return l <= r;
  case ExprNode::Eq:
    return l == r;
  case ExprNode::Ne:
    return l != r;
  default: {
    moveAbsRight(*ctx.script, a, b);
    uint64_t v = op == ExprNode::BitAnd   ? l & r
                 : op == ExprNode::BitXor ? l ^ r
                                          : l | r;
    return {a.sec, a.forceAbsolute, v - a.getSecAddr(), a.loc};
  }
  }
}

static void checkIfExists(LinkerScript &script, const OutputSectionDesc &osd,
                          StringRef location) {
  if (osd.location.empty() && script.errorOnMissingSection)
    script.recordError(location + ": undefined section " + osd.name);
}

// Operands are evaluated in the order lld's lambdas evaluate theirs: left to
// right, except that `/` and `%` read the divisor first.
ExprValue Expr::operator()(Ctx &ctx) const {
  const ExprNode &n = *node;
  LinkerScript &s = *ctx.script;
  // Null while the script is read: nothing has an address or a size.
  OutputSection *osec = n.osd ? n.osd->osec : nullptr;
  auto lhs = [&] { return n.l(ctx).getValue(); };
  auto rhs = [&] { return n.r(ctx).getValue(); };

  switch (n.kind) {
  case ExprNode::Constant:
    return n.val;
  case ExprNode::Symbol:
    return s.getSymbolValue(n.name, n.loc);

  case ExprNode::Div:
  case ExprNode::Mod: {
    ExprValue b = n.r(ctx);
    return applyBinary(ctx, n.kind, b.getValue() ? n.l(ctx) : 0, b, n.loc);
  }
  case ExprNode::LogOr:
    return lhs() || rhs();
  case ExprNode::LogAnd:
    return lhs() && rhs();
  case ExprNode::BitNot:
    return ~lhs();
  case ExprNode::LogNot:
    return !lhs();
  case ExprNode::Neg:
    return -lhs();

  case ExprNode::Ternary:
    return n.cond(ctx).getValue() ? n.l(ctx) : n.r(ctx);

  case ExprNode::Compound: {
    ExprValue a = s.getSymbolValue(n.name, n.loc), b = n.l(ctx);
    // Unlike `&`, `^` and `|`, their assignments give absolute values.
    if (n.op != ExprNode::Add && n.op != ExprNode::Sub)
      a = a.getValue(), b = b.getValue();
    return applyBinary(ctx, n.op, a, b, n.loc);
  }

  case ExprNode::Absolute: {
    ExprValue i = n.l(ctx);
    i.forceAbsolute = true;
    return i;
  }
  case ExprNode::Addr:
    checkIfExists(s, *n.osd, n.loc);
    return {osec ? osec->anchor(false) : nullptr, false, 0, n.loc};
  case ExprNode::AlignDot: {
    uint64_t dot = s.getDot();
    return alignToPowerOf2(dot, lhs());
  }
  case ExprNode::AlignExpr: {
    ExprValue v = n.l(ctx);
    v.alignment = rhs();
    return v;
  }
  case ExprNode::Alignof:
    checkIfExists(s, *n.osd, n.loc);
    return osec ? osec->addralign : 1;
  case ExprNode::Assert:
    if (!lhs())
      s.recordError(n.name);
    return s.getDot();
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
    return (s.getDot() + align - 1) & -align;
  }
  case ExprNode::DataSegmentRelroEnd:
    return alignToPowerOf2(s.getDot(), ctx.arg.maxPageSize);
  case ExprNode::Defined: {
    // Return 1 if s is defined. If the definition is only found in a linker
    // script, it must happen before this DEFINED.
    Symbol *sym = ctx.symtab->find(n.name);
    return sym && sym->isDefined() && s.scriptSymOrder.lookup(sym) < n.order;
  }
  case ExprNode::Dot:
    return s.getDot();
  case ExprNode::Loadaddr:
    checkIfExists(s, *n.osd, n.loc);
    return osec ? osec->getLMA() : 0;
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
    return osec ? osec->size() : 0;
  case ExprNode::SizeofHeaders:
    return ctx.out.elfHeader ? getHeaderSize(ctx) : 0;

  default: {
    ExprValue a = n.l(ctx);
    return applyBinary(ctx, n.kind, a, n.r(ctx), n.loc);
  }
  }
}

ExprValue LinkerScript::getSymbolValue(StringRef name, StringRef loc) {
  if (name == ".") {
    if (state)
      return {state->outSec->anchor(false), false, dot - state->outSec->addr,
              loc};
    ErrAlways(ctx) << loc << ": unable to get location counter value";
    return 0;
  }

  // No symbol exists while the script is read (FLAGS(), TYPE=, =fill).
  if (Symbol *sym = active ? ctx.symtab->find(name) : nullptr) {
    if (sym->isDefined()) {
      ExprValue v{sym->getSection(), false, sym->value, loc};
      // Retain the original st_type, so that the alias will get the same
      // behavior in relocation processing.
      v.type = sym->type;
      return v;
    }
    if (sym->isShared() && !errorOnMissingSection)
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
