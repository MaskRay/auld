//===- SymbolTable.cpp - port of lld/ELF/SymbolTable.cpp ------------------===//

#include "SymbolTable.h"
#include "Config.h"
#include "InputFiles.h"
#include "Support/Parallel.h"
#include "Symbols.h"

using namespace llvm::ELF;
using namespace lld;
using namespace lld::elf;

Symbol *SymbolTable::symBlocks[maxSymBlocks];
std::atomic<uint32_t> SymbolTable::numSymBlocks;

void SymbolTable::newSymBlock() {
  uint32_t b = numSymBlocks.fetch_add(1, std::memory_order_relaxed);
  if (b >= maxSymBlocks)
    Fatal(ctx) << "too many symbols";
  constexpr size_t size = sizeof(Symbol) << symBlockShift;
  symBlocks[b] = static_cast<Symbol *>(arena().alloc(size, alignof(Symbol)));
  asanPoison(symBlocks[b], size);
  // Handle 0 is none: block 0 starts at slot 1.
  nextHandle = b << symBlockShift | (b == 0);
  endHandle = (b + 1) << symBlockShift;
}

void SymbolTable::init(size_t numSymbols) {
  // About one symbol per bucket.
  size_t n = PowerOf2Ceil(std::max<size_t>(numSymbols, 1024));
  buckets = static_cast<std::atomic<uint32_t> *>(
      mmapAnon(n * sizeof(std::atomic<uint32_t>)));
  if (!buckets)
    Fatal(ctx) << "cannot allocate the symbol table";
  mask = n - 1;
  // Fresh memory is written before it is read.
  const size_t chunk = 1 << 16;
  parallelFor(ctx, 0, (n + chunk - 1) / chunk, [&](size_t i) {
    size_t b = i * chunk, e = std::min(n, b + chunk);
    memset(static_cast<void *>(buckets + b), 0, (e - b) * sizeof(*buckets));
  });
  symVector.reserve(std::min<size_t>(numSymbols, n));
}

void SymbolTable::wrap(Symbol *sym, Symbol *real, Symbol *wrap) {
  // Redirect __real_foo to the original foo and foo to the original __wrap_foo.
  wrapped[real->getName()] = sym;
  wrapped[sym->getName()] = wrap;

  // Propagate symbol usage information to the redirected symbols.
  if (sym->isUsedInRegularObj)
    wrap->isUsedInRegularObj = true;
  if (real->isUsedInRegularObj)
    sym->isUsedInRegularObj = true;
  else if (!sym->isDefined())
    sym->isUsedInRegularObj = false;

  // Renaming is complete and no one refers to real, which leaves .symtab and
  // .dynsym: it takes sym's name and definition, what lld's memcpy shows.
  real->nameData.store(sym->nameData.load(std::memory_order_relaxed),
                       std::memory_order_relaxed);
  real->nameSize = sym->nameSize;
  real->hasVersionSuffix = sym->hasVersionSuffix;
  real->file = sym->file;
  real->value = sym->value;
  real->size = sym->size;
  real->section = sym->section;
  real->binding = sym->binding;
  real->type = sym->type;
  real->stOther = sym->stOther;
  real->symbolKind = sym->symbolKind;
  real->isUsedInRegularObj = false;
}

void SymbolTable::setScriptNameTail(const Symbol *sym, StringRef name) {
  for (StringRef buf : scriptBuffers) {
    if (name.data() < buf.begin() || name.data() >= buf.end())
      continue;
    StringRef tail(name.end(), buf.end() - name.end());
    tail = tail.take_front(tail.find('\0'));
    scriptNameTails[sym] = ctx.saver.save(tail).data();
    return;
  }
  scriptNameTails.erase(sym);
}

// Find an existing symbol or create a new one.
Symbol *SymbolTable::insert(StringRef name) {
  // <name>@@<version> means the symbol is the default version.
  StringRef key = name;
  size_t pos = name.find('@');
  if (pos != StringRef::npos && pos + 1 < name.size() && name[pos + 1] == '@')
    key = name.take_front(pos);

  Symbol *sym = nullptr;
  if (LLVM_UNLIKELY(!wrapped.empty()))
    if (auto it = wrapped.find(key); it != wrapped.end())
      sym = it->second;
  const char *copy = nullptr;
  if (!sym) {
    if (LLVM_UNLIKELY(!buckets))
      init(0);
    uint64_t hash = xxh3_64bits(key);
    sym = findInChain(buckets[hash & mask].load(std::memory_order_acquire), 0,
                      key, hash >> 48);
    // A new symbol gets a NUL-terminated copy: a name in a linker script
    // has no NUL.
    if (!sym) {
      copy = ctx.saver.save(name).data();
      sym = intern(StringRef(copy, key.size()), hash);
    }
  }
  insert(sym);
  if (pos != StringRef::npos) {
    const bool isDefault = key.size() != name.size();
    const bool fresh = sym->nameData.load(std::memory_order_relaxed) == copy;
    if (isDefault || fresh) {
      if (!fresh)
        sym->nameData.store(ctx.saver.save(name).data(),
                            std::memory_order_release);
      sym->nameSize = name.size();
      if (LLVM_UNLIKELY(!scriptBuffers.empty()))
        setScriptNameTail(sym, name);
    }
    sym->hasVersionSuffix = true;
  }
  return sym;
}

// This variant of addSymbol is used by BinaryFile::parse to check duplicate
// symbol errors.
Symbol *SymbolTable::addAndCheckDuplicate(StringRef name,
                                          const Defined &newSym) {
  Symbol *sym = insert(name);
  if (sym->isDefined())
    sym->checkDuplicate(ctx, newSym);
  sym->resolve(ctx, newSym);
  sym->isUsedInRegularObj = true;
  return sym;
}

Symbol *SymbolTable::find(StringRef name) {
  Symbol *sym = nullptr;
  if (auto it = wrapped.find(name); it != wrapped.end()) {
    sym = it->second;
  } else if (buckets) {
    uint64_t hash = xxh3_64bits(name);
    sym = findInChain(buckets[hash & mask].load(std::memory_order_acquire), 0,
                      name, hash >> 48);
  }
  return sym && sym->inserted ? sym : nullptr;
}

// A version script/dynamic list is only meaningful for a Defined symbol.
static bool canBeVersioned(const Symbol &sym) {
  return sym.isDefined() || sym.isCommon() || sym.isLazy();
}

static std::string demangleForVersion(StringRef name) {
  auto [base, ver] = name.split('@');
  std::string s = demangle(base);
  if (!ver.empty() && !ver.starts_with('@'))
    s += "@" + ver;
  return s;
}

// Map from demangled name to symbols, for exact lookups in extern "C++" blocks.
DenseMap<std::string, SmallVector<Symbol *, 0>> &
SymbolTable::getDemangledSyms() {
  if (!demangledSyms) {
    demangledSyms.emplace();
    for (Symbol *sym : getSymbols())
      if (canBeVersioned(*sym))
        (*demangledSyms)[demangleForVersion(sym->getName())].push_back(sym);
  }
  return *demangledSyms;
}

SmallVector<Symbol *, 0> SymbolTable::findByVersion(SymbolVersion ver) {
  if (ver.isExternCpp)
    return getDemangledSyms().lookup(ver.name.str());
  if (Symbol *sym = find(ver.name))
    if (canBeVersioned(*sym))
      return {sym};
  return {};
}

// Set symbol versions to symbols. This function handles patterns containing no
// wildcard characters. Return false if no symbol definition matches ver.
bool SymbolTable::assignExactVersion(SymbolVersion ver, uint16_t versionId) {
  // Get a list of symbols which we need to assign the version to.
  SmallVector<Symbol *, 0> syms = findByVersion(ver);

  auto getName = [&ctx = ctx](uint16_t ver) -> std::string {
    if (ver == VER_NDX_LOCAL)
      return "VER_NDX_LOCAL";
    if (ver == VER_NDX_GLOBAL)
      return "VER_NDX_GLOBAL";
    return "version '" + ctx.arg.versionDefinitions[ver].name + "'";
  };

  // Assign the version.
  for (Symbol *sym : syms) {
    // Skip symbols containing version info because symbol versions specified by
    // symbol names take precedence over version scripts.
    if (sym->hasVersionSuffix)
      continue;

    // If the version has not been assigned, assign versionId to the symbol.
    if (!sym->versionScriptAssigned) {
      sym->versionScriptAssigned = true;
      sym->versionId = versionId;
    }
    if (sym->versionId == versionId)
      continue;

    Warn(ctx) << "attempt to reassign symbol '" << ver.name << "' of "
              << getName(sym->versionId) << " to " << getName(versionId);
  }
  return !syms.empty();
}

namespace {
struct WildcardPattern {
  SingleStringMatcher matcher;
  bool isExternCpp;
  uint16_t versionId;
  WildcardPattern(const SymbolVersion &ver, uint16_t versionId)
      : matcher(ver.name), isExternCpp(ver.isExternCpp), versionId(versionId) {}
};

// Finds the first pattern that matches a name. A pattern is tried only if three
// bytes of its literal text are in the name, which rules out most of them.
class WildcardMatcher {
public:
  WildcardMatcher(ArrayRef<WildcardPattern> pats);
  const WildcardPattern *find(StringRef name) const;

private:
  // The low 24 bits of `bytes` are the three bytes.
  static uint32_t hash(uint32_t bytes) {
    return (bytes << 8) * 0x9e3779b1 >> 20;
  }
  ArrayRef<WildcardPattern> pats;
  // Bit i % 64 is for pattern i: by its three bytes, or `always` without any.
  std::array<uint64_t, 4096> byBytes{};
  uint64_t always = 0;
};
} // namespace

WildcardMatcher::WildcardMatcher(ArrayRef<WildcardPattern> pats) : pats(pats) {
  // To try a few patterns is cheaper than to look at all bytes of the name.
  if (pats.size() < 8) {
    always = ~uint64_t(0);
    return;
  }
  for (size_t i = 0; i != pats.size(); ++i) {
    const uint64_t bit = uint64_t(1) << i % 64;
    StringRef s = pats[i].matcher.str();
    if (pats[i].isExternCpp || s.find_first_of("[\\") != StringRef::npos)
      s = "";
    while (s.size() >= 3 &&
           s.take_front(3).find_first_of("*?") != StringRef::npos)
      s = s.drop_front();
    if (s.size() < 3)
      always |= bit;
    else
      byBytes[hash(uint8_t(s[0]) << 16 | uint8_t(s[1]) << 8 | uint8_t(s[2]))] |=
          bit;
  }
}

const WildcardPattern *WildcardMatcher::find(StringRef name) const {
  uint64_t bits = always;
  if (always != ~uint64_t(0)) {
    uint32_t bytes = 0;
    for (uint8_t c : name) {
      bytes = bytes << 8 | c;
      bits |= byBytes[hash(bytes)];
    }
  }
  std::optional<std::string> demangled;
  for (size_t i = 0; i != pats.size(); ++i) {
    const WildcardPattern &pat = pats[i];
    if (!(bits >> i % 64 & 1))
      continue;
    if (pat.isExternCpp && !demangled)
      demangled = demangleForVersion(name);
    if (pat.matcher.match(pat.isExternCpp ? StringRef(*demangled) : name))
      return &pat;
  }
  return nullptr;
}

// This function processes version scripts by updating the versionId member of
// symbols.
void SymbolTable::scanVersionScript() {
  std::string buf;
  // First, we assign versions to exact matching symbols,
  // i.e. version definitions not containing any glob meta-characters.
  for (VersionDefinition &v : ctx.arg.versionDefinitions) {
    auto assignExact = [&](SymbolVersion pat, uint16_t id, StringRef ver) {
      bool found = assignExactVersion(pat, id);
      // A definition foo@v1 is keyed by "foo@v1"; look it up so that the
      // pattern is not reported as undefined.
      buf = pat.name + "@" + v.name;
      found |= !findByVersion({StringRef(buf), pat.isExternCpp,
                               /*hasWildCard=*/false})
                    .empty();
      if (!found && !ctx.arg.undefinedVersion)
        Err(ctx) << "version script assignment of '" << ver << "' to symbol '"
                 << pat.name << "' failed: symbol not defined";
    };
    for (SymbolVersion &pat : v.nonLocalPatterns)
      if (!pat.hasWildcard)
        assignExact(pat, v.id, v.name);
    for (SymbolVersion pat : v.localPatterns)
      if (!pat.hasWildcard)
        assignExact(pat, VER_NDX_LOCAL, "local");
  }

  // Next, collect wildcards in precedence order, where "*" patterns have the
  // lowest precedence in GNU ld.
  SmallVector<WildcardPattern, 0> pats, asterisks;
  // The scope of the last "*".
  std::optional<bool> asteriskIsLocal;
  bool asteriskReported = false;
  for (auto it = ctx.arg.versionDefinitions.rbegin(),
            e = ctx.arg.versionDefinitions.rend();
       it != e; ++it) {
    VersionDefinition &v = *it;
    for (bool isLocal : {false, true}) {
      uint16_t id = isLocal ? uint16_t(VER_NDX_LOCAL) : v.id;
      for (SymbolVersion &pat :
           isLocal ? v.localPatterns : v.nonLocalPatterns) {
        if (!pat.hasWildcard)
          continue;
        if (pat.name != "*") {
          pats.emplace_back(pat, id);
          continue;
        }
        const char *conflict = nullptr;
        if (asteriskIsLocal && *asteriskIsLocal != isLocal)
          conflict = "both 'local' and 'global' scopes";
        else if (asteriskIsLocal && !isLocal)
          conflict = "multiple version definitions";
        if (conflict && !asteriskReported) {
          Warn(ctx) << "wildcard pattern '*' is used for " << conflict
                    << " in version script";
          asteriskReported = true;
        }
        asteriskIsLocal = isLocal;
        asterisks.emplace_back(pat, id);
      }
    }
  }
  pats.append(asterisks);

  // Calls fn(symbol, versionId) for the first of `pats` that matches a symbol.
  auto matchWildcards = [&](auto fn) {
    if (pats.empty())
      return;
    const WildcardMatcher matcher(pats);
    parallelForEach(
        ctx, getSymbols(),
        [&](Symbol *sym) {
          if (!canBeVersioned(*sym))
            return;
          if (auto *pat = matcher.find(sym->getName()))
            fn(sym, pat->versionId);
        },
        1024);
  };

  // Exact matching takes precedence over wildcard matching, so a wildcard
  // assigns a version only if none has been assigned.
  matchWildcards([](Symbol *sym, uint16_t id) {
    if (!sym->versionScriptAssigned && !sym->hasVersionSuffix)
      sym->versionId = id;
  });

  // Handle --dynamic-list. If a specified symbol is also matched by local: in a
  // version script, the version script takes precedence.
  auto exportSym = [](Symbol *sym, uint16_t = 0) {
    sym->isExported = sym->inDynamicList = true;
  };
  pats.clear();
  for (SymbolVersion &ver : ctx.arg.dynamicList) {
    if (ver.hasWildcard)
      pats.emplace_back(ver, 0);
    else
      for (Symbol *sym : findByVersion(ver))
        exportSym(sym);
  }
  matchWildcards(exportSym);
}

Symbol *SymbolTable::addUnusedUndefined(StringRef name, uint8_t binding) {
  Symbol *sym = insert(name);
  sym->resolve(ctx, Undefined{ctx.internalFile, binding, STV_DEFAULT, 0});
  return sym;
}
