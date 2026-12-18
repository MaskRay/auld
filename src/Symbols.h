//===- Symbols.h - port of lld/ELF/Symbols.h --------------------*- C++ -*-===//

// Every global symbol is one 64-byte, cache-line-aligned Symbol with a kind
// tag; lld's symbol classes do not exist. Local symbols have no objects.
#ifndef LLD_ELF_SYMBOLS_H
#define LLD_ELF_SYMBOLS_H

#include "Config.h"

namespace lld::elf {
class InputFile;
class InputSection;
class Symbol;
struct Defined;
struct Undefined;
struct CommonSymbol;
struct SharedSymbol;
struct LazySymbol;

// Returns a string representation for a symbol for diagnostics.
std::string toStr(Ctx &, const Symbol &);
const ELFSyncStream &operator<<(const ELFSyncStream &, const Symbol *);

enum {
  // True if an undefined or shared symbol is used from a live section.
  USED = 1 << 0,
  NEEDS_GOT = 1 << 1,
  NEEDS_PLT = 1 << 2,
  HAS_DIRECT_RELOC = 1 << 3,
  // True if this symbol needs a canonical PLT entry, or (during
  // postScanRelocations) a copy relocation.
  NEEDS_COPY = 1 << 4,
  NEEDS_TLSDESC = 1 << 5,
  NEEDS_TLSGD = 1 << 6,
  NEEDS_GOT_DTPREL = 1 << 7,
  NEEDS_TLSIE = 1 << 8,
  NEEDS_GOT_AUTH = 1 << 9,
  // A relaxable GOT load was not relaxed: the symbol was an ifunc, absolute
  // or TLS, or preemptible, when the relocation was scanned.
  NO_GOT_RELAX = 1 << 10,
  NEEDS_TLSDESC_AUTH = 1 << 11,
  // A PLT entry of the symbol may be the target of an indirect branch.
  THUNK_ACCESSED = 1 << 12,
  // On AArch64, the symbol needs special relocation and metadata semantics
  // because it's tagged, under the AArch64 MemtagABI.
  TAGGED = 1 << 13,
};

// A global symbol. Who may write what:
// - a serial phase: any field;
// - a parallel pass over chunks of symVector: any field of its own symbols;
// - a parallel pass over relocations (scan, gc mark): only `flags`, by
//   fetch_or after testing that a bit is missing;
// - never the one-bit flags or the state bits (each group shares a word)
//   where another thread may write the same symbol.
// Threads that intern names during the serial resolution read only nameData,
// next and hashTag; the last two do not change then.
class alignas(64) Symbol {
public:
  enum Kind : uint8_t {
    PlaceholderKind,
    DefinedKind,
    CommonKind,
    SharedKind,
    UndefinedKind,
    LazyKind,
  };

  Kind kind() const { return static_cast<Kind>(symbolKind); }

  // The NUL-terminated name. Atomic because inserting "foo@@v" repoints the
  // symbol of "foo" at the longer name while names are interned.
  std::atomic<const char *> nameData;

  // The file from which this symbol was created.
  InputFile *file;

  // Defined: offset in `section`. Shared: st_value.
  uint64_t value;
  // Defined, Common, Shared.
  uint64_t size;
  union {
    // Defined: nullptr if absolute.
    InputSection *section;
    // Common, Shared.
    uint32_t alignment;
    // Undefined: the section index if in a discarded section, 0 otherwise.
    uint32_t discardedSecIdx;
  };

  // Length of the name; parseSymbolVersion cuts off the version.
  uint32_t nameSize;

  // SymbolTable's: the handle of the next symbol in the hash chain.
  uint32_t next;

  // A ctx.symAux index used to access GOT/PLT entry indexes and the .dynsym
  // index; 0 if the symbol has none. Allocated in postScanRelocations().
  uint32_t auxIdx;

  // SymbolTable's: the top 16 bits of the hash of the key.
  uint16_t hashTag;

  uint16_t versionId;

  // True if this symbol is preemptible at load time.
  uint16_t isPreemptible : 1;

  // True if the symbol was used for linking and thus need to be added to the
  // output file's symbol table.
  uint16_t isUsedInRegularObj : 1;

  // Used by a Defined symbol with protected or default visibility, to record
  // whether it is required to be exported into .dynsym.
  uint16_t isExported : 1;

  // True if this symbol is specified by --trace-symbol option.
  uint16_t traced : 1;

  // True if the name contains '@'.
  uint16_t hasVersionSuffix : 1;

  // True if this symbol is in the Iplt sub-section of the Plt and the Igot
  // sub-section of the .got.plt or .got.
  uint16_t isInIplt : 1;

  // True if this symbol needs a GOT entry and its GOT entry is actually in
  // Igot. This will be true only for certain non-preemptible ifuncs.
  uint16_t gotInIgot : 1;

  // True if defined relative to a section discarded by ICF.
  uint16_t folded : 1;

  // Allow reuse of a bit between architecture-exclusive symbol flags.
  uint16_t archSpecificBit : 1;

  // True if this symbol is defined by a symbol assignment or wrapped by --wrap.
  uint16_t scriptDefined : 1;

  // True if defined in a DSO. There may also be a definition in a relocatable
  // object file.
  uint16_t dsoDefined : 1;

  // True if defined in a DSO as protected visibility.
  uint16_t dsoProtected : 1;

  uint16_t versionScriptAssigned : 1;

  // True if the symbol is in the --dynamic-list file.
  uint16_t inDynamicList : 1;

  // Used to track if there has been at least one undefined reference to the
  // symbol.
  uint16_t referenced : 1;

  // What the relocation scan found (NEEDS_GOT, ...) and the mark bits of
  // --gc-sections.
  std::atomic<uint16_t> flags;

  // The next three fields have the same meaning as the ELF symbol attributes.
  uint8_t type : 4; // symbol type

  // Symbol binding.
  uint8_t binding : 4;

  uint8_t stOther; // st_other field value

  uint8_t symbolKind;

  // State bits of symbol resolution, written by its serial pass only.
  // True if the symbol is in SymbolTable::getSymbols().
  uint8_t inserted : 1;
  // True if a COMDAT group with this name as its signature was kept.
  uint8_t comdatTaken : 1;
  // Undefined: true if the definition was in a non-prevailing COMDAT group.
  uint8_t nonPrevailing : 1;
  // True if every bitcode definition can be omitted from the symbol table.
  uint8_t ltoCanOmit : 1;
  // True if --wrap redirects references to this symbol: LTO must keep it.
  uint8_t referencedAfterWrap : 1;

  // Symbols are referenced by pointer throughout the linker, so an implicit
  // copy would create a dangerous duplicate.
  Symbol(const Symbol &o) = delete;
  Symbol &operator=(const Symbol &) = delete;

  // A Placeholder named `name` that is in no hash chain.
  explicit Symbol(StringRef name)
      : nameData(name.data()), file(nullptr), value(0), size(0),
        section(nullptr), nameSize(name.size()), next(0), auxIdx(0), hashTag(0),
        versionId(llvm::ELF::VER_NDX_GLOBAL), isPreemptible(false),
        isUsedInRegularObj(false), isExported(false), traced(false),
        hasVersionSuffix(false), isInIplt(false), gotInIgot(false),
        folded(false), archSpecificBit(false), scriptDefined(false),
        dsoDefined(false), dsoProtected(false), versionScriptAssigned(false),
        inDynamicList(false), referenced(false), flags(0), type(0), binding(0),
        stOther(0), symbolKind(PlaceholderKind), inserted(false),
        comdatTaken(false), nonPrevailing(false), ltoCanOmit(false),
        referencedAfterWrap(false) {}

  // Symbol visibility. This is the computed minimum visibility of all
  // observed non-DSO symbols.
  uint8_t visibility() const { return stOther & 3; }
  void setVisibility(uint8_t visibility) {
    stOther = (stOther & ~3) | visibility;
  }

  uint8_t computeBinding(Ctx &) const;
  bool isGlobal() const { return binding == llvm::ELF::STB_GLOBAL; }
  bool isWeak() const { return binding == llvm::ELF::STB_WEAK; }

  bool isUndefined() const { return symbolKind == UndefinedKind; }
  bool isCommon() const { return symbolKind == CommonKind; }
  bool isDefined() const { return symbolKind == DefinedKind; }
  bool isShared() const { return symbolKind == SharedKind; }
  bool isPlaceholder() const { return symbolKind == PlaceholderKind; }

  bool isLocal() const { return binding == llvm::ELF::STB_LOCAL; }

  bool isLazy() const { return symbolKind == LazyKind; }

  // True if this is an undefined weak symbol. This only works once
  // all input files have been added.
  bool isUndefWeak() const { return isWeak() && isUndefined(); }

  // The kind-checked forms of lld's dyn_cast<Defined>(sym)->section and
  // dyn_cast<Undefined>(sym)->discardedSecIdx.
  InputSection *getSection() const { return isDefined() ? section : nullptr; }
  uint32_t getDiscardedSecIdx() const {
    return isUndefined() ? discardedSecIdx : 0;
  }

  StringRef getName() const {
    return {nameData.load(std::memory_order_relaxed), nameSize};
  }

  void parseSymbolVersion(Ctx &);

  // Get the NUL-terminated version suffix ("", "@...", or "@@...").
  const char *getVersionSuffix() const {
    StringRef name = getName();
    return name.data() + name.size();
  }

  uint32_t getGotIdx(Ctx &ctx) const { return ctx.symAux[auxIdx].gotIdx; }
  uint32_t getPltIdx(Ctx &ctx) const { return ctx.symAux[auxIdx].pltIdx; }
  uint32_t getTlsDescIdx(Ctx &ctx) const {
    return ctx.symAux[auxIdx].tlsDescIdx;
  }
  uint32_t getTlsGdIdx(Ctx &ctx) const { return ctx.symAux[auxIdx].tlsGdIdx; }
  uint32_t getDynsymIdx(Ctx &ctx) const { return ctx.symAux[auxIdx].dynsymIdx; }

  // S + A. Also what .symtab shows: a TLS symbol's offset in the TLS segment.
  uint64_t getVA(Ctx &ctx, int64_t addend = 0) const;
  uint64_t getGotVA(Ctx &ctx) const;
  uint64_t getGotPltVA(Ctx &ctx) const;
  uint64_t getPltVA(Ctx &ctx) const;

  bool isInGot(Ctx &ctx) const { return getGotIdx(ctx) != uint32_t(-1); }
  bool isInPlt(Ctx &ctx) const { return getPltIdx(ctx) != uint32_t(-1); }

  // Defined or Shared.
  uint64_t getSize() const { return size; }

  // The following functions are used for symbol resolution: `other` is what
  // lld passes as a temporary Defined, Undefined, ... (see NewSymbol).
  void resolve(Ctx &, const Undefined &other);
  void resolve(Ctx &, const CommonSymbol &other);
  void resolve(Ctx &, const Defined &other);
  void resolve(Ctx &, const LazySymbol &other);
  void resolve(Ctx &, const SharedSymbol &other);

  // If this is a lazy symbol, extract an input file and add the symbol in the
  // file to the symbol table.
  void extract(Ctx &) const;

  void checkDuplicate(Ctx &, const Defined &other) const;

  void setFlags(uint16_t bits) {
    if ((flags.load(std::memory_order_relaxed) & bits) != bits)
      flags.fetch_or(bits, std::memory_order_relaxed);
  }
  bool hasFlag(uint16_t bit) const {
    return flags.load(std::memory_order_relaxed) & bit;
  }

  bool needsDynReloc() const {
    return flags.load(std::memory_order_relaxed) &
           (NEEDS_COPY | NEEDS_GOT | NEEDS_PLT | NEEDS_TLSDESC | NEEDS_TLSGD |
            NEEDS_GOT_DTPREL | NEEDS_TLSIE | NEEDS_GOT_AUTH |
            NEEDS_TLSDESC_AUTH);
  }
  void allocateAux(Ctx &ctx) {
    auxIdx = ctx.symAux.size();
    ctx.symAux.emplace_back();
  }

  bool isTagged() const { return hasFlag(TAGGED); }

  bool isSection() const { return type == llvm::ELF::STT_SECTION; }
  bool isTls() const { return type == llvm::ELF::STT_TLS; }
  bool isFunc() const { return type == llvm::ELF::STT_FUNC; }
  bool isGnuIFunc() const { return type == llvm::ELF::STT_GNU_IFUNC; }
  bool isObject() const { return type == llvm::ELF::STT_OBJECT; }
  bool isFile() const { return type == llvm::ELF::STT_FILE; }

  // lld's mergeProperties for a symbol that is not a DSO's.
  void mergeVisibility(uint8_t otherStOther) {
    if (uint8_t ov = otherStOther & 3; ov != llvm::ELF::STV_DEFAULT) {
      uint8_t v = visibility();
      setVisibility(v == llvm::ELF::STV_DEFAULT ? ov : std::min(v, ov));
    }
  }

private:
  bool shouldReplace(Ctx &, const Defined &other) const;
  bool shouldReplaceCommon(Ctx &, const Defined &other) const;
  void resolveLazy(Ctx &, const Undefined &other);
  void resolveUndefined(Ctx &, const LazySymbol &other);
};
static_assert(sizeof(Symbol) == 64 && alignof(Symbol) == 64,
              "a symbol is exactly one cache line");

// What lld passes to Symbol::resolve and overwrite as a temporary Defined,
// Undefined, ...: the new state of a symbol. A value, never a symbol object.
struct NewSymbol {
  InputFile *file;
  uint8_t binding;
  uint8_t stOther;
  uint8_t type;
  Symbol::Kind kind;

  uint8_t visibility() const { return stOther & 3; }
  bool isGlobal() const { return binding == llvm::ELF::STB_GLOBAL; }
  bool isWeak() const { return binding == llvm::ELF::STB_WEAK; }

protected:
  NewSymbol(Symbol::Kind kind, InputFile *file, uint8_t binding,
            uint8_t stOther, uint8_t type)
      : file(file), binding(binding), stOther(stOther), type(type), kind(kind) {
  }
  // lld's Symbol::overwrite: the fields every kind replaces.
  void overwriteBase(Symbol &sym) const;
};

// Print out a log message for --trace-symbol.
void printTraceSymbol(const NewSymbol &sym, StringRef name);

// A symbol that is defined in the current output file.
struct Defined : NewSymbol {
  Defined(InputFile *file, uint8_t binding, uint8_t stOther, uint8_t type,
          uint64_t value, uint64_t size, InputSection *section)
      : NewSymbol(Symbol::DefinedKind, file, binding, stOther, type),
        value(value), size(size), section(section) {}
  void overwrite(Symbol &sym) const;

  uint64_t value;
  uint64_t size;
  InputSection *section;
};

// A common symbol.
struct CommonSymbol : NewSymbol {
  CommonSymbol(InputFile *file, uint8_t binding, uint8_t stOther, uint8_t type,
               uint64_t alignment, uint64_t size)
      : NewSymbol(Symbol::CommonKind, file, binding, stOther, type),
        alignment(alignment), size(size) {}
  void overwrite(Symbol &sym) const {
    overwriteBase(sym);
    sym.alignment = alignment;
    sym.size = size;
  }

  uint32_t alignment;
  uint64_t size;
};

struct Undefined : NewSymbol {
  Undefined(InputFile *file, uint8_t binding, uint8_t stOther, uint8_t type,
            uint32_t discardedSecIdx = 0)
      : NewSymbol(Symbol::UndefinedKind, file, binding, stOther, type),
        discardedSecIdx(discardedSecIdx) {}
  void overwrite(Symbol &sym) const {
    overwriteBase(sym);
    sym.discardedSecIdx = discardedSecIdx;
    sym.nonPrevailing = nonPrevailing;
  }

  // The section index if in a discarded section, 0 otherwise.
  uint32_t discardedSecIdx;
  bool nonPrevailing = false;
};

struct SharedSymbol : NewSymbol {
  SharedSymbol(InputFile &file, uint8_t binding, uint8_t stOther, uint8_t type,
               uint64_t value, uint64_t size, uint32_t alignment)
      : NewSymbol(Symbol::SharedKind, &file, binding, stOther, type),
        value(value), size(size), alignment(alignment),
        dsoProtected(visibility() == llvm::ELF::STV_PROTECTED) {
    // GNU ifunc is a mechanism to allow user-supplied functions to resolve PLT
    // slot values at load-time.
    if (this->type == llvm::ELF::STT_GNU_IFUNC)
      this->type = llvm::ELF::STT_FUNC;
  }
  void overwrite(Symbol &sym) const {
    overwriteBase(sym);
    sym.dsoProtected = dsoProtected;
    sym.value = value;
    sym.size = size;
    sym.alignment = alignment;
  }

  uint64_t value; // st_value
  uint64_t size;  // st_size
  uint32_t alignment;
  bool dsoProtected;
};

// A symbol of an object file between --start-lib and --end-lib, or of an
// archive member, that has not been extracted.
struct LazySymbol : NewSymbol {
  LazySymbol(InputFile &file)
      : NewSymbol(Symbol::LazyKind, &file, llvm::ELF::STB_GLOBAL,
                  llvm::ELF::STV_DEFAULT, llvm::ELF::STT_NOTYPE) {}
  void overwrite(Symbol &sym) const { overwriteBase(sym); }
};

// A new Placeholder that is not in the symbol table.
Symbol *makeSymbol(StringRef name);
// lld's makeDefined (which returns a Defined *), for linker-made symbols that
// are not in the symbol table.
Symbol *makeDefined(InputFile *file, StringRef name, uint8_t binding,
                    uint8_t stOther, uint8_t type, uint64_t value,
                    uint64_t size, InputSection *section);

void reportDuplicate(Ctx &, const Symbol &sym, const InputFile *newFile,
                     InputSection *errSec, uint64_t errOffset);
void maybeWarnUnorderableSymbol(Ctx &, const Symbol *sym);
bool computeIsPreemptible(Ctx &, const Symbol &sym);
void parseVersionAndComputeIsPreemptible(Ctx &);

// Like llvm::demangle.
std::string demangle(StringRef mangledName);

// lld's isa_and_nonnull<SharedFile>(file).
bool isSharedFile(const InputFile *file);

//===--- Symbol resolution: the one implementation of lld's rules ---===//

LLVM_ATTRIBUTE_ALWAYS_INLINE void NewSymbol::overwriteBase(Symbol &sym) const {
  if (LLVM_UNLIKELY(sym.traced))
    printTraceSymbol(*this, sym.getName());
  sym.file = file;
  sym.type = type;
  sym.binding = binding;
  sym.stOther = (stOther & ~3) | sym.visibility();
  sym.symbolKind = kind;
}

LLVM_ATTRIBUTE_ALWAYS_INLINE void Defined::overwrite(Symbol &sym) const {
  // Only an Undefined or a Shared symbol can have a DSO as its file.
  if (LLVM_UNLIKELY(sym.isUndefined() || sym.isShared()) &&
      isSharedFile(sym.file))
    sym.versionId = llvm::ELF::VER_NDX_GLOBAL;
  overwriteBase(sym);
  sym.value = value;
  sym.size = size;
  sym.section = section;
}

// Compare two symbols. Return true if the new symbol should win.
LLVM_ATTRIBUTE_ALWAYS_INLINE bool
Symbol::shouldReplace(Ctx &ctx, const Defined &other) const {
  if (LLVM_UNLIKELY(isCommon()))
    return shouldReplaceCommon(ctx, other);
  if (!isDefined())
    return true;

  return !isGlobal() && other.isGlobal();
}

LLVM_ATTRIBUTE_ALWAYS_INLINE void Symbol::resolve(Ctx &ctx,
                                                  const Defined &other) {
  mergeVisibility(other.stOther);
  if (shouldReplace(ctx, other))
    other.overwrite(*this);
}

LLVM_ATTRIBUTE_ALWAYS_INLINE void Symbol::resolve(Ctx &ctx,
                                                  const Undefined &other) {
  mergeVisibility(other.stOther);
  // An undefined symbol with non default visibility must be resolved
  // within the component being linked. Demote SharedSymbol to Undefined.
  if (isPlaceholder()) {
    other.overwrite(*this);
    return;
  }
  if (LLVM_UNLIKELY(isShared() &&
                    other.visibility() != llvm::ELF::STV_DEFAULT)) {
    ctx.sharedSymbolDemoted = true;
    other.overwrite(*this);
    return;
  }

  if (LLVM_UNLIKELY(traced))
    printTraceSymbol(other, getName());

  if (isLazy())
    return resolveLazy(ctx, other);

  if (isUndefined() || isShared()) {
    // Undefined symbols in a SharedFile do not change the binding.
    if (isSharedFile(other.file))
      return;
    // The binding will be weak if there is at least one reference and all are
    // weak.
    if (other.binding != llvm::ELF::STB_WEAK || !referenced)
      binding = other.binding;
    // -u creates a placeholder Undefined (internalFile, STT_NOTYPE).
    // Adopt the real file and type from the object file's undefined.
    if (LLVM_UNLIKELY(file == ctx.internalFile)) {
      file = other.file;
      type = other.type;
    }
  }
}

LLVM_ATTRIBUTE_ALWAYS_INLINE void Symbol::resolve(Ctx &ctx,
                                                  const LazySymbol &other) {
  if (isPlaceholder()) {
    other.overwrite(*this);
    return;
  }

  if (LLVM_LIKELY(!isUndefined())) {
    // See the comment in resolve(Ctx &, const Undefined &).
    if (isDefined() && LLVM_UNLIKELY(!ctx.backwardReferences.empty()))
      ctx.backwardReferences.erase(this);
    return;
  }
  resolveUndefined(ctx, other);
}
} // namespace lld::elf

#endif
