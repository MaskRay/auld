//===- Symbols.cpp - port of lld/ELF/Symbols.cpp --------------------------===//

#include "Symbols.h"
#include "InputFiles.h"
#include "InputSection.h"
#include "Support/Parallel.h"
#include "SymbolTable.h"
#include "llvm/Demangle/Demangle.h"

using namespace llvm::ELF;
using namespace lld;
using namespace lld::elf;

std::string elf::demangle(StringRef mangledName) {
  return llvm::demangle(
      std::string_view(mangledName.data(), mangledName.size()));
}

// Returns a symbol for an error message.
static std::string maybeDemangleSymbol(Ctx &ctx, StringRef symName) {
  return ctx.arg.demangle ? demangle(symName) : symName.str();
}

std::string elf::toStr(Ctx &ctx, const Symbol &sym) {
  StringRef name = sym.getName();
  std::string ret = maybeDemangleSymbol(ctx, name);

  const char *suffix = sym.getVersionSuffix();
  if (*suffix == '@')
    (ret += suffix) += ctx.symtab->getScriptNameTail(sym);
  return ret;
}

std::string elf::toStr(Ctx &ctx, SymbolRef ref) {
  if (ref.isLocal())
    return maybeDemangleSymbol(ctx, ref.localName());
  return toStr(ctx, ref.global());
}

const ELFSyncStream &elf::operator<<(const ELFSyncStream &s,
                                     const Symbol *sym) {
  return s << toStr(s.ctx, *sym);
}

bool elf::isSharedFile(const InputFile *file) {
  return file && file->kind() == InputFile::SharedKind;
}

Symbol *elf::makeSymbol(StringRef name) { return make<Symbol>(name); }

Symbol *elf::makeDefined(InputFile *file, StringRef name, uint8_t binding,
                         uint8_t stOther, uint8_t type, uint64_t value,
                         uint64_t size, InputSection *section) {
  Symbol *sym = makeSymbol(name);
  Defined(file, binding, stOther, type, value, size, section).overwrite(*sym);
  return sym;
}

// If a symbol name contains '@', the characters after that is
// a symbol version name. This function parses that.
void Symbol::parseSymbolVersion(Ctx &ctx) {
  // Return if localized by a local: pattern in a version script.
  if (versionId == VER_NDX_LOCAL)
    return;
  StringRef s = getName();
  size_t pos = s.find('@');
  if (pos == StringRef::npos)
    return;
  StringRef verstr = s.substr(pos + 1);

  // Truncate the symbol name so that it doesn't include the version string.
  nameSize = pos;

  if (verstr.empty())
    return;

  // If this is not in this DSO, it is not a definition.
  if (!isDefined())
    return;

  // '@@' in a symbol name means the default version.
  // It is usually the most recent one.
  bool isDefault = (verstr[0] == '@');
  if (isDefault)
    verstr = verstr.substr(1);

  for (const VersionDefinition &ver : namedVersionDefs(ctx)) {
    if (ver.name != verstr)
      continue;

    // Like GNU ld, localize a versioned symbol (foo@v1 or foo@@v1) if a local:
    // pattern in its own node v1 matches foo and no global: pattern does.
    StringRef base = s.take_front(pos);
    std::string demangled = demangle(base);
    auto matches = [&](ArrayRef<SymbolVersion> pats) {
      for (const SymbolVersion &pat : pats) {
        StringRef name = pat.isExternCpp ? StringRef(demangled) : base;
        if (pat.hasWildcard ? SingleStringMatcher(pat.name).match(name)
                            : pat.name == name)
          return true;
      }
      return false;
    };
    if (!matches(ver.nonLocalPatterns) && matches(ver.localPatterns))
      versionId = VER_NDX_LOCAL;
    else
      versionId = isDefault ? ver.id : ver.id | VERSYM_HIDDEN;
    return;
  }

  // It is an error if the specified version is not defined.
  if (ctx.arg.shared)
    ErrAlways(ctx) << file << ": symbol " << s << " has undefined version "
                   << verstr;
}

void Symbol::extract(Ctx &ctx) const {
  file->lazy = false;
  parseFile(ctx, file);
}

uint8_t Symbol::computeBinding(Ctx &ctx) const {
  auto v = visibility();
  if ((v != STV_DEFAULT && v != STV_PROTECTED) || versionId == VER_NDX_LOCAL)
    return STB_LOCAL;
  if (binding == STB_GNU_UNIQUE && !ctx.arg.gnuUnique)
    return STB_GLOBAL;
  return binding;
}

// Print out a log message for --trace-symbol.
void elf::printTraceSymbol(const NewSymbol &sym, StringRef name) {
  std::string s;
  if (sym.kind == Symbol::UndefinedKind)
    s = ": reference to ";
  else if (sym.kind == Symbol::LazyKind)
    s = ": lazy definition of ";
  else if (sym.kind == Symbol::SharedKind)
    s = ": shared definition of ";
  else if (sym.kind == Symbol::CommonKind)
    s = ": common definition of ";
  else
    s = ": definition of ";

  Msg(sym.file->ctx) << sym.file << s << name;
}

static void recordWhyExtract(Ctx &ctx, const InputFile *reference,
                             const InputFile &extracted, const Symbol &sym) {
  ctx.whyExtractRecords.push_back({toStr(ctx, reference), &extracted, &sym});
}

void elf::maybeWarnUnorderableSymbol(Ctx &ctx, const Symbol *sym) {
  if (!ctx.arg.warnSymbolOrdering)
    return;

  // If UnresolvedPolicy::Ignore is used, no "undefined symbol" error/warning is
  // emitted.
  if (sym->isUndefined() && !sym->discardedSecIdx &&
      ctx.arg.unresolvedSymbols == UnresolvedPolicy::Ignore)
    return;

  const InputFile *file = sym->file;
  auto report = [&](StringRef s) { Warn(ctx) << file << s << sym->getName(); };
  if (sym->isDefined()) {
    if (!sym->section)
      report(": unable to order absolute symbol: ");
    else if (sym->section->kind == InputSection::Anchor)
      report(": unable to order synthetic symbol: ");
    else if (!sym->section->isLive())
      report(": unable to order discarded symbol: ");
  } else if (sym->isUndefined()) {
    if (sym->discardedSecIdx)
      report(": unable to order discarded symbol: ");
    else
      report(": unable to order undefined symbol: ");
  } else {
    report(": unable to order shared symbol: ");
  }
}

// Returns true if a symbol can be replaced at load-time by a symbol
// with the same name defined in other ELF executable or DSO.
bool elf::computeIsPreemptible(Ctx &ctx, const Symbol &sym) {
  // Only symbols with default visibility that appear in dynsym can be
  // preempted. Symbols with protected visibility cannot be preempted.
  if (sym.visibility() != STV_DEFAULT)
    return false;

  // At this point copy relocations have not been created yet.
  if (!sym.isDefined())
    return !sym.isUndefined() || ctx.arg.zDynamicUndefined;

  if (!ctx.arg.shared)
    return false;

  if (ctx.arg.symbolic ||
      (ctx.arg.bsymbolic == BsymbolicKind::NonWeak &&
       sym.binding != STB_WEAK) ||
      (ctx.arg.bsymbolic == BsymbolicKind::Functions && sym.isFunc()) ||
      (ctx.arg.bsymbolic == BsymbolicKind::NonWeakFunctions && sym.isFunc() &&
       sym.binding != STB_WEAK))
    return sym.inDynamicList;
  return true;
}

void elf::parseVersionAndComputeIsPreemptible(Ctx &ctx) {
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  constexpr size_t chunkSize = 4096;
  const size_t numChunks = (syms.size() + chunkSize - 1) / chunkSize;
  // Only a bitcode definition sets ltoCanOmit: without one, the loop does not
  // test it.
  auto run = [&](auto hasBitcode) {
    parallelForDiags(ctx, 0, numChunks, [&](size_t c) {
      size_t begin = c * chunkSize;
      for (Symbol *sym :
           syms.slice(begin, std::min(chunkSize, syms.size() - begin))) {
        if (sym->hasVersionSuffix)
          sym->parseSymbolVersion(ctx);
        if (sym->computeBinding(ctx) == STB_LOCAL) {
          sym->isExported = false;
          continue;
        }
        if (!sym->isDefined() && !sym->isCommon()) {
          sym->isPreemptible = computeIsPreemptible(ctx, *sym);
        } else if (ctx.arg.exportDynamic &&
                   (!hasBitcode || sym->isUsedInRegularObj ||
                    !sym->ltoCanOmit)) {
          sym->isExported = true;
          sym->isPreemptible = computeIsPreemptible(ctx, *sym);
        }
      }
    });
  };
  if (ctx.bitcodeFiles.empty())
    run(std::false_type());
  else
    run(std::true_type());
}

// A reference to a lazy symbol: extract its file unless the reference is
// weak.
void Symbol::resolveLazy(Ctx &ctx, const Undefined &other) {
  // An undefined weak will not extract archive members. See comment on Lazy
  // in Symbols.h for the details.
  if (other.binding == STB_WEAK) {
    binding = STB_WEAK;
    type = other.type;
    return;
  }

  // Do extra check for --warn-backrefs.
  bool backref = ctx.arg.warnBackrefs && file->groupId < other.file->groupId;
  extract(ctx);

  if (!ctx.arg.whyExtract.empty())
    recordWhyExtract(ctx, other.file, *file, *this);

  // We don't report backward references to weak symbols as they can be
  // overridden later.
  if (backref && !isWeak())
    ctx.backwardReferences.try_emplace(this, std::make_pair(other.file, file));
}

bool Symbol::shouldReplaceCommon(Ctx &ctx, const Defined &other) const {
  if (ctx.arg.warnCommon)
    Warn(ctx) << "common " << getName() << " is overridden";
  return !other.isWeak();
}

void elf::reportDuplicate(Ctx &ctx, const Symbol &sym, const InputFile *newFile,
                          InputSection *errSec, uint64_t errOffset) {
  if (ctx.arg.allowMultipleDefinition)
    return;
  // In glibc<2.32, crti.o has .gnu.linkonce.t.__x86.get_pc_thunk.bx, which is
  // sort of proto-comdat.
  const Symbol *d = &sym;
  if (!d->isDefined() || d->getName() == "__x86.get_pc_thunk.bx")
    return;
  // Allow absolute symbols with the same value for GNU ld compatibility.
  if (!d->section && !errSec && errOffset && d->value == errOffset)
    return;
  // An anchor stands for lld's OutputSection, which has no location.
  InputSection *sec1 = d->section;
  if (!sec1 || sec1->kind == InputSection::Anchor || !errSec) {
    Err(ctx) << "duplicate symbol: " << &sym << "\n>>> defined in " << sym.file
             << "\n>>> defined in " << newFile;
    return;
  }

  auto diag = Err(ctx);
  diag << "duplicate symbol: " << &sym << "\n>>> defined at ";
  auto tell = diag.tell();
  diag << sec1->getSrcMsg(sym.getName(), d->value);
  if (tell != diag.tell())
    diag << "\n>>>            ";
  diag << sec1->getObjMsg(d->value) << "\n>>> defined at ";
  tell = diag.tell();
  diag << errSec->getSrcMsg(sym.getName(), errOffset);
  if (tell != diag.tell())
    diag << "\n>>>            ";
  diag << errSec->getObjMsg(errOffset);
}

void Symbol::checkDuplicate(Ctx &ctx, const Defined &other) const {
  // lld: dyn_cast_or_null<InputSectionBase>(other.section), which is null for
  // an OutputSection.
  if (!isWeak() && !other.isWeak())
    reportDuplicate(ctx, *this, other.file,
                    other.section && other.section->kind != InputSection::Anchor
                        ? other.section
                        : nullptr,
                    other.value);
}

void Symbol::resolve(Ctx &ctx, const CommonSymbol &other) {
  mergeVisibility(other.stOther);
  if (isDefined() && !isWeak()) {
    if (ctx.arg.warnCommon)
      Warn(ctx) << "common " << getName() << " is overridden";
    return;
  }

  if (isCommon()) {
    if (ctx.arg.warnCommon)
      Warn(ctx) << "multiple common of " << getName();
    alignment = std::max(alignment, other.alignment);
    if (size < other.size) {
      file = other.file;
      size = other.size;
    }
    return;
  }

  if (isShared()) {
    // Increase st_size if the shared symbol has a larger st_size.
    uint64_t oldSize = size;
    other.overwrite(*this);
    if (oldSize > size)
      size = oldSize;
  } else {
    other.overwrite(*this);
  }
}

// A lazy definition for an undefined symbol: extract the file unless the
// reference is weak.
void Symbol::resolveUndefined(Ctx &ctx, const LazySymbol &other) {
  // An undefined weak will not extract archive members. See comment on Lazy in
  // Symbols.h for the details.
  if (isWeak()) {
    uint8_t ty = type;
    other.overwrite(*this);
    type = ty;
    binding = STB_WEAK;
    return;
  }

  const InputFile *oldFile = file;
  other.file->lazy = false;
  parseFile(ctx, other.file);
  if (!ctx.arg.whyExtract.empty())
    recordWhyExtract(ctx, oldFile, *file, *this);
}

void Symbol::resolve(Ctx &ctx, const SharedSymbol &other) {
  isExported = true;
  if (isPlaceholder()) {
    other.overwrite(*this);
    return;
  }
  if (isCommon()) {
    // See the comment in resolve(Ctx &, const CommonSymbol &) above.
    if (other.size > size)
      size = other.size;
    return;
  }
  if (visibility() == STV_DEFAULT && (isUndefined() || isLazy())) {
    // An undefined symbol with non default visibility must be satisfied
    // in the same DSO.
    uint8_t bind = binding;
    other.overwrite(*this);
    binding = bind;
  } else if (traced)
    printTraceSymbol(other, getName());
}
