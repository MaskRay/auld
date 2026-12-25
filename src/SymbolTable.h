//===- SymbolTable.h - port of lld/ELF/SymbolTable.h ------------*- C++ -*-===//
#ifndef LLD_ELF_SYMBOLTABLE_H
#define LLD_ELF_SYMBOLTABLE_H

#include "Support/Hash.h"
#include "Symbols.h"

namespace lld::elf {
struct ArmCmseEntryFunction {
  Symbol *acleSeSym;
  Symbol *sym;
};

// All global symbols and, sharing the symbol of the same name, the COMDAT
// group signatures. Open hashing with lock-free chains, never rehashed.
class SymbolTable {
public:
  SymbolTable(Ctx &ctx) : ctx(ctx) {}
  // The inserted symbols, in the order lld would have created them.
  ArrayRef<Symbol *> getSymbols() const { return symVector; }
  // The same in chunks, for parallel loops.
  static constexpr size_t chunkSize = 4096;
  size_t getNumChunks() const {
    return (symVector.size() + chunkSize - 1) / chunkSize;
  }
  ArrayRef<Symbol *> getChunk(size_t c) const {
    return getSymbols().slice(c * chunkSize).take_front(chunkSize);
  }

  void wrap(Symbol *sym, Symbol *real, Symbol *wrap);

  // Sizes the table for about numSymbols distinct names. Main thread, once,
  // before the first intern.
  void init(size_t numSymbols);

  // The symbol whose key is `name`, created as a Placeholder if there is
  // none. The only thread-safe entry: `hash` is xxh3_64bits(name), and
  // name.data() is NUL-terminated or followed by "@@".
  Symbol *intern(StringRef name, uint64_t hash);
  // A cache hint for a batch of intern calls.
  void prefetchBucket(uint64_t hash) const {
    __builtin_prefetch(&buckets[hash & mask]);
  }

  // The functions below are for the serial resolution pass and later.

  // Makes an interned symbol, a Placeholder so far, part of the link.
  Symbol *insert(Symbol *sym) {
    if (!sym->inserted) {
      sym->inserted = true;
      symVector.push_back(sym);
    }
    return sym;
  }
  // lld's insert: "foo@@v" shares the symbol of "foo".
  Symbol *insert(StringRef name);
  // The text of every linker script.
  SmallVector<StringRef, 0> scriptBuffers;
  // What follows a versioned name that lld keeps pointing into a linker
  // script, up to a NUL: lld's getVersionSuffix reads on. Else "".
  const char *getScriptNameTail(const Symbol &sym) const {
    if (LLVM_LIKELY(scriptNameTails.empty()))
      return "";
    const char *tail = scriptNameTails.lookup(&sym);
    return tail ? tail : "";
  }
  Symbol *addAndCheckDuplicate(StringRef name, const Defined &newSym);

  void scanVersionScript();

  // The inserted symbol named `name`, or nullptr.
  Symbol *find(StringRef name);

  Symbol *addUnusedUndefined(StringRef name,
                             uint8_t binding = llvm::ELF::STB_GLOBAL);

  // Set of .so files to not link the same shared object file more than once.
  DenseMap<StringRef, SharedFile *> soNames;

  // The Map of __acle_se_<sym>, <sym> pairs found in the input objects.
  // Key is the <sym> name.
  MapVector<StringRef, ArmCmseEntryFunction> cmseSymMap;

  // Map of symbols defined in the Arm CMSE import library. The linker must
  // preserve the addresses in the output objects.
  MapVector<StringRef, Symbol *> cmseImportLib;

  // True if <sym> from the input Arm CMSE import library is written to the
  // output Arm CMSE import library.
  DenseSet<StringRef> inCMSEOutImpLib;

private:
  SmallVector<Symbol *, 0> findByVersion(SymbolVersion ver);
  DenseMap<std::string, SmallVector<Symbol *, 0>> &getDemangledSyms();
  bool assignExactVersion(SymbolVersion ver, uint16_t versionId);

  // Interned symbols live in blocks of 2^symBlockShift; a symbol's 32-bit
  // handle is (block << symBlockShift | slot), and handle 0 is none.
  static constexpr unsigned symBlockShift = 12;
  // One fewer than 2^20, so that the end of the last block's handles fits.
  static constexpr uint32_t maxSymBlocks = (uint32_t(1) << 20) - 1;
  static Symbol *symBlocks[maxSymBlocks];
  static std::atomic<uint32_t> numSymBlocks;
  // The calling thread's next free handle and the end of its block.
  static inline thread_local uint32_t nextHandle = 0, endHandle = 0;
  static Symbol *fromHandle(uint32_t h) {
    return symBlocks[h >> symBlockShift] + (h & ((1u << symBlockShift) - 1));
  }
  void newSymBlock();
  // The symbol with key `name` in the chain [head, stop), or nullptr.
  static Symbol *findInChain(uint32_t head, uint32_t stop, StringRef name,
                             uint16_t tag);

  Ctx &ctx;

  // A bucket holds the handle of the newest symbol of its chain, which runs
  // through Symbol::next. A low size estimate only lengthens chains.
  std::atomic<uint32_t> *buckets = nullptr;
  size_t mask = 0;

  // Lookups that --wrap redirected: name -> symbol.
  StringMap<Symbol *> wrapped;
  DenseMap<const Symbol *, const char *> scriptNameTails;
  void setScriptNameTail(const Symbol *sym, StringRef name);

  // Global symbols in insertion order, which must be deterministic.
  SmallVector<Symbol *, 0> symVector;

  // Demangled name -> symbols (1:N, versions differ), for "extern C++ {}"
  // in version scripts.
  std::optional<DenseMap<std::string, SmallVector<Symbol *, 0>>> demangledSyms;
};

// A symbol's key is its NUL-terminated name up to the NUL or a "@@", whatever
// nameSize says: parseSymbolVersion cuts "foo@v" to "foo" but not its key.
LLVM_ATTRIBUTE_ALWAYS_INLINE Symbol *
SymbolTable::findInChain(uint32_t head, uint32_t stop, StringRef name,
                         uint16_t tag) {
  const size_t n = name.size();
  for (uint32_t h = head; h != stop;) {
    Symbol *s = fromHandle(h);
    if (s->hashTag == tag) {
      const char *p = s->nameData.load(std::memory_order_acquire);
      if (strncmp(p, name.data(), n) == 0 &&
          (!p[n] || (p[n] == '@' && p[n + 1] == '@')))
        return s;
    }
    h = s->next;
  }
  return nullptr;
}

LLVM_ATTRIBUTE_ALWAYS_INLINE Symbol *SymbolTable::intern(StringRef name,
                                                         uint64_t hash) {
  // The loser of a race to publish a name keeps its slot for its next new name.
  std::atomic<uint32_t> &bucket = buckets[hash & mask];
  const uint16_t tag = hash >> 48;
  uint32_t head = bucket.load(std::memory_order_acquire);
  Symbol *fresh = nullptr;
  for (uint32_t stop = 0;;) {
    if (Symbol *s = findInChain(head, stop, name, tag))
      return s;
    if (!fresh) {
      if (LLVM_UNLIKELY(nextHandle == endHandle))
        newSymBlock();
      Symbol *slot = fromHandle(nextHandle);
      asanUnpoison(slot, sizeof(Symbol));
      fresh = new (slot) Symbol(name);
      fresh->hashTag = tag;
    }
    fresh->next = stop = head;
    if (bucket.compare_exchange_strong(head, nextHandle,
                                       std::memory_order_acq_rel)) {
      ++nextHandle;
      return fresh;
    }
    // Another thread published first: look at what it added.
  }
}
} // namespace lld::elf

#endif
