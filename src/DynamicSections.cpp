//===- DynamicSections.cpp - sections of dynamically linked output --------===//

#include "DynamicSections.h"
#include "Memtag.h"
#include "Support/Parallel.h"
#include "SymbolTable.h"
#include "Target.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

// h = h * 33 + c per character, four characters per multiplication chain.
static uint32_t hashGnu(StringRef name) {
  uint32_t h = 5381;
  auto *p = reinterpret_cast<const uint8_t *>(name.data());
  const uint8_t *e = p + name.size();
  for (; e - p >= 4; p += 4)
    h = h * (33 * 33 * 33 * 33) + p[0] * (33 * 33 * 33) + p[1] * (33 * 33) +
        p[2] * 33 + p[3];
  for (; p != e; ++p)
    h = h * 33 + *p;
  return h;
}

static uint32_t hashSysV(StringRef name) {
  uint32_t h = 0;
  for (uint8_t c : name) {
    h = (h << 4) + c;
    h ^= (h >> 24) & 0xf0;
  }
  return h & 0x0fffffff;
}

// Returns the number of entries in .gnu.version_d: the number of
// non-VER_NDX_LOCAL-non-VER_NDX_GLOBAL definitions, plus 1.
// Note that we don't support vd_cnt > 1 yet.
static unsigned getVerDefNum(Ctx &ctx) {
  return namedVersionDefs(ctx).size() + 1;
}

//===--- .dynsym ---===//

DynSymbolTableSection::DynSymbolTableSection(Ctx &ctx,
                                             StringTableSection &strTabSec)
    : SyntheticSection(ctx, ".dynsym", SHT_DYNSYM, SHF_ALLOC, ctx.arg.wordsize),
      strTabSec(strTabSec) {
  entsize = LLD_ELF_SIZEOF(ctx, Sym);
  size = entsize;
}

void DynSymbolTableSection::addSymbols(bool computeBinding) {
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  constexpr size_t chunkSize = 8192;
  size_t numChunks = (syms.size() + chunkSize - 1) / chunkSize;
  // The symbols of a chunk, each with the offset of its name from the
  // chunk's first name, so that the serial part below does not touch the
  // symbols again.
  constexpr uint32_t noName = UINT32_MAX;
  struct Chunk {
    ArenaVec<Entry> found;
    uint32_t strSize = 0;
    // Those from a shared file: they may need a Verneed entry.
    ArenaVec<Symbol *> shared;
  };
  auto *chunks = allocN<Chunk>(numChunks);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    Chunk ch;
    size_t begin = c * chunkSize;
    for (Symbol *sym :
         syms.slice(begin, std::min(chunkSize, syms.size() - begin))) {
      if (!sym->isUsedInRegularObj || !includeInSymtab(ctx, *sym))
        continue;
      if (computeBinding)
        sym->binding = sym->computeBinding(ctx);
      // computeBinding might localize a symbol that was considered exported
      // but then synthesized as hidden (e.g. _DYNAMIC).
      if (!(sym->isExported || sym->isPreemptible) || sym->isLocal())
        continue;
      const uint32_t nameSize = sym->getName().size();
      ch.found.push_back({sym, nameSize ? ch.strSize : noName});
      if (nameSize)
        ch.strSize += nameSize + 1;
      // A copy relocated symbol is a Defined of its shared file.
      if (isSharedFile(sym->file) && !sym->isUndefined())
        ch.shared.push_back(sym);
    }
    chunks[c] = std::move(ch);
  });
  size_t n = 0, strSize = 0;
  for (size_t c = 0; c != numChunks; ++c) {
    n += chunks[c].found.size;
    strSize += chunks[c].strSize;
  }
  // The names follow each other in .dynstr, in the order of the symbols:
  // a gap there that write tasks of .dynstr fill from this list.
  uint32_t strOff = strTabSec.addGap(
      strSize,
      [](void *self, uint8_t *buf, size_t task) {
        static_cast<DynSymbolTableSection *>(self)->writeNames(buf, task);
      },
      this, (n + symsPerTask - 1) / symsPerTask);
  symbols.reserve(n);
  for (size_t c = 0; c != numChunks; ++c) {
    for (const Entry &e : chunks[c].found)
      symbols.push_back(
          {e.sym, e.strTabOffset == noName ? 0 : strOff + e.strTabOffset});
    strOff += chunks[c].strSize;
    for (Symbol *sym : chunks[c].shared)
      if (static_cast<SharedFile *>(sym->file)->isNeeded)
        addVerneed(ctx, *sym);
  }
  size = getNumSymbols() * entsize;
}

void DynSymbolTableSection::finalizeContents() {
  if (OutputSection *sec = strTabSec.parent)
    parent->link = sec->sectionIndex;

  // Section's Info field has the index of the first non-local symbol.
  // Because the first symbol entry is a null entry, 1 is the first.
  parent->info = 1;

  // NB: It also sorts Symbols to meet the GNU hash table requirements.
  if (ctx.in.gnuHashTab)
    ctx.in.gnuHashTab->addSymbols(symbols);

  // The .dynsym index of a symbol is in its ctx.symAux entry: give one to
  // the symbols without (count, then assign, in chunks).
  constexpr size_t chunkSize = 4096;
  const size_t n = symbols.size();
  const size_t numChunks = (n + chunkSize - 1) / chunkSize;
  SmallVector<uint32_t, 0> newAux(numChunks + 1);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t count = 0;
    for (size_t i = c * chunkSize, e = std::min(i + chunkSize, n); i != e; ++i)
      count += symbols[i].sym->auxIdx == 0;
    newAux[c + 1] = count;
  });
  uint32_t next = ctx.symAux.size();
  for (size_t c = 0; c != numChunks; ++c) {
    uint32_t count = newAux[c + 1];
    newAux[c] = next;
    next += count;
  }
  ctx.symAux.resize(next);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t aux = newAux[c];
    for (size_t i = c * chunkSize, e = std::min(i + chunkSize, n); i != e;
         ++i) {
      Symbol *sym = symbols[i].sym;
      if (!sym->auxIdx)
        sym->auxIdx = aux++;
      ctx.symAux[sym->auxIdx].dynsymIdx = i + 1;
    }
  });
  size = getNumSymbols() * entsize;
}

template <class E>
void DynSymbolTableSection::writeTask(uint8_t *buf, size_t task) {
  size_t begin = task * symsPerTask;
  size_t end = std::min(begin + symsPerTask, size_t(symbols.size()));
  // The first entry is a null entry as per the ELF spec.
  auto *eSym = reinterpret_cast<typename E::Sym *>(buf) + 1 + begin;
  for (size_t i = begin; i != end; ++i, ++eSym) {
    const Symbol &sym = *symbols[i].sym;
    eSym->st_name = symbols[i].strTabOffset;
    eSym->st_info = stInfo(sym.binding, sym.type);
    eSym->st_other = sym.stOther;
    uint32_t shndx = SHN_UNDEF;
    if (sym.isDefined() && !sym.hasFlag(NEEDS_COPY)) {
      const OutputSection *os = sym.section ? sym.section->parent : nullptr;
      shndx = !os                                 ? uint32_t(SHN_ABS)
              : os->sectionIndex >= SHN_LORESERVE ? uint32_t(SHN_XINDEX)
                                                  : os->sectionIndex;
    }
    eSym->st_shndx = shndx;
    eSym->st_value = sym.getVA(ctx);
    // st_size is not significant for undefined symbols: leave it as zero, so
    // that the output does not depend on symbol sizes in DSOs.
    eSym->st_size = shndx != SHN_UNDEF ? sym.size : 0;
  }
}

void DynSymbolTableSection::writeTo(uint8_t *buf, size_t task) {
  invokeOnKind(ctx.arg.ekind,
               [&](auto e) { writeTask<decltype(e)>(buf, task); });
}

void DynSymbolTableSection::writeNames(uint8_t *strBuf, size_t task) const {
  size_t begin = task * symsPerTask;
  size_t end = std::min(begin + symsPerTask, size_t(symbols.size()));
  for (size_t i = begin; i != end; ++i) {
    // An empty name is the string at offset 0.
    if (uint32_t off = symbols[i].strTabOffset) {
      StringRef name = symbols[i].sym->getName();
      memcpy(strBuf + off, name.data(), name.size());
      strBuf[off + name.size()] = '\0';
    }
  }
}

//===--- .gnu.hash, .hash ---===//

GnuHashTableSection::GnuHashTableSection(Ctx &ctx)
    : SyntheticSection(ctx, ".gnu.hash", SHT_GNU_HASH, SHF_ALLOC,
                       ctx.arg.wordsize) {}

// Returns the next power of two that is strictly greater than a.
static uint64_t nextPowerOf2(uint64_t a) {
  a |= a >> 1;
  a |= a >> 2;
  a |= a >> 4;
  a |= a >> 8;
  a |= a >> 16;
  a |= a >> 32;
  return a + 1;
}

void GnuHashTableSection::finalizeContents() {
  if (OutputSection *sec = ctx.in.dynSymTab->parent)
    parent->link = sec->sectionIndex;

  // Computes bloom filter size in word size. We want to allocate 12
  // bits for each symbol. It must be a power of two.
  if (numDefined == 0) {
    maskWords = 1;
  } else {
    uint64_t numBits = numDefined * 12;
    maskWords = nextPowerOf2(numBits / (ctx.arg.wordsize * 8));
  }

  size = 16;                            // Header
  size += ctx.arg.wordsize * maskWords; // Bloom filter
  size += nBuckets * 4;                 // Hash buckets
  size += numDefined * 4;               // Hash values
}

template <class E> void GnuHashTableSection::writeTask(uint8_t *buf) {
  using Word = typename E::Word;
  ArrayRef<DynSymbolTableSection::Entry> symbols = ctx.in.dynSymTab->symbols;
  symbols = symbols.slice(symbols.size() - numDefined);
  // Write a header.
  auto *hdr = reinterpret_cast<Word *>(buf);
  hdr[0] = nBuckets;
  hdr[1] = ctx.in.dynSymTab->getNumSymbols() - symbols.size();
  hdr[2] = maskWords;
  hdr[3] = Shift2;
  buf += 16;

  // Write the 2-bit bloom filter. The output buffer of a new file is zero.
  auto *bloom = reinterpret_cast<typename E::Addr *>(buf);
  constexpr unsigned c = E::is64 ? 64 : 32;
  memset(buf, 0, sizeof(*bloom) * maskWords);
  for (const DynSymbolTableSection::Entry &sym : symbols) {
    // When C = 64, we choose a word with bits [6:...] and set 1 to two bits in
    // the word using bits [0:5] and [26:31].
    size_t i = (sym.hash / c) & (maskWords - 1);
    bloom[i] = bloom[i] | typename E::UInt(1) << (sym.hash % c) |
               typename E::UInt(1) << ((sym.hash >> Shift2) % c);
  }
  buf += sizeof(*bloom) * maskWords;

  // Write the hash table.
  auto *buckets = reinterpret_cast<Word *>(buf);
  memset(buckets, 0, nBuckets * 4);
  constexpr uint32_t none = UINT32_MAX;
  uint32_t oldBucket = none;
  Word *values = buckets + nBuckets;
  uint32_t bucketIdx = symbols.empty() ? none : symbols[0].hash % nBuckets;
  for (size_t i = 0, e = symbols.size(); i != e; ++i) {
    // Write a hash value. It represents a sequence of chains that share the
    // same hash modulo value. The last element of each chain is terminated by
    // LSB 1.
    uint32_t hash = symbols[i].hash;
    const uint32_t nextBucketIdx =
        i + 1 == e ? none : symbols[i + 1].hash % nBuckets;
    bool isLastInChain = bucketIdx != nextBucketIdx;
    hash = isLastInChain ? hash | 1 : hash & ~1;
    *values++ = hash;

    // Write a hash bucket. Hash buckets contain indices in the following hash
    // value table.
    if (bucketIdx != oldBucket) {
      buckets[bucketIdx] = symbols[i].sym->getDynsymIdx(ctx);
      oldBucket = bucketIdx;
    }
    bucketIdx = nextBucketIdx;
  }
}

void GnuHashTableSection::writeTo(uint8_t *buf, size_t) {
  invokeOnKind(ctx.arg.ekind, [&](auto e) { writeTask<decltype(e)>(buf); });
}

// Add symbols to this symbol hash table. Note that this function
// destructively sort a given vector -- which is needed because
// GNU-style hash table places some sorting requirements.
void GnuHashTableSection::addSymbols(
    SmallVectorImpl<DynSymbolTableSection::Entry> &v) {
  // One visit per symbol, in parallel: is it defined, and its hash if so.
  // `dest` is scratch that is written before it is read: a symbol's bucket,
  // then its place.
  constexpr uint32_t undefined = UINT32_MAX;
  const size_t n = v.size();
  constexpr size_t chunkSize = 2048;
  const size_t numChunks = (n + chunkSize - 1) / chunkSize;
  uint32_t *dest = allocN<uint32_t>(n);
  SmallVector<uint32_t, 0> counts(numChunks);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    // A symbol and its name are two cache misses in a row: fetch them ahead.
    constexpr size_t symAhead = 16, nameAhead = 8;
    uint32_t count = 0;
    for (size_t i = c * chunkSize, e = std::min(i + chunkSize, n); i != e;
         ++i) {
      if (i + symAhead < e)
        __builtin_prefetch(v[i + symAhead].sym);
      if (i + nameAhead < e)
        __builtin_prefetch(v[i + nameAhead].sym->getName().data());
      const Symbol *b = v[i].sym;
      const bool defined = b->isDefined();
      v[i].hash = defined ? hashGnu(b->getName()) : 0;
      dest[i] = defined ? 0 : undefined;
      count += defined;
    }
    counts[c] = count;
  });
  numDefined = 0;
  for (uint32_t count : counts)
    numDefined += count;

  // We chose load factor 4 for the on-disk hash table. For each hash
  // collision, the dynamic linker will compare a uint32_t hash value.
  // Since the integer comparison is quite fast, we believe we can
  // make the load factor even larger. 4 is just a conservative choice.
  //
  // Note that we don't want to create a zero-sized hash table because
  // Android loader as of 2018 doesn't like a .gnu.hash containing such
  // table. If that's the case, we create a hash table with one unused
  // dummy slot.
  nBuckets = std::max<size_t>(numDefined / 4, 1);

  if (numDefined == 0)
    return;

  // lld moves the undefined symbols to the front (a stable partition) and
  // sorts the defined ones by (bucketIdx, strTabOffset). The name offsets
  // increase with the position, so a stable counting sort by bucket gives
  // that order.
  SmallVector<uint32_t, 0> starts(nBuckets + 1);
  for (size_t i = 0; i != n; ++i)
    if (dest[i] != undefined) {
      dest[i] = v[i].hash % nBuckets;
      ++starts[dest[i] + 1];
    }
  starts[0] = n - numDefined;
  for (size_t i = 0; i != nBuckets; ++i)
    starts[i + 1] += starts[i];
  uint32_t numUndefined = 0;
  for (size_t i = 0; i != n; ++i)
    dest[i] = dest[i] == undefined ? numUndefined++ : starts[dest[i]]++;
  // In place: each swap moves one entry to where it belongs.
  for (size_t i = 0; i != n; ++i)
    while (dest[i] != i) {
      const uint32_t j = dest[i];
      std::swap(v[i], v[j]);
      std::swap(dest[i], dest[j]);
    }
}

HashTableSection::HashTableSection(Ctx &ctx)
    : SyntheticSection(ctx, ".hash", SHT_HASH, SHF_ALLOC, 4) {
  entsize = 4;
}

void HashTableSection::finalizeContents() {
  DynSymbolTableSection *symTab = ctx.in.dynSymTab;

  if (OutputSection *sec = symTab->parent)
    parent->link = sec->sectionIndex;

  unsigned numEntries = 2;               // nbucket and nchain.
  numEntries += symTab->getNumSymbols(); // The chain entries.

  // Create as many buckets as there are symbols.
  numEntries += symTab->getNumSymbols();
  size = numEntries * 4;
}

void HashTableSection::writeTo(uint8_t *buf, size_t) {
  invokeOnKind(ctx.arg.ekind, [&](auto e) {
    using Word = typename decltype(e)::Word;
    DynSymbolTableSection *symTab = ctx.in.dynSymTab;
    unsigned numSymbols = symTab->getNumSymbols();
    memset(buf, 0, size);

    auto *words = reinterpret_cast<Word *>(buf);
    words[0] = numSymbols; // nbucket
    words[1] = numSymbols; // nchain

    Word *buckets = words + 2;
    Word *chains = buckets + numSymbols;

    for (const DynSymbolTableSection::Entry &s : symTab->symbols) {
      Symbol *sym = s.sym;
      StringRef name = sym->getName();
      unsigned i = sym->getDynsymIdx(ctx);
      uint32_t hash = hashSysV(name) % numSymbols;
      chains[i] = buckets[hash];
      buckets[hash] = i;
    }
  });
}

//===--- .dynamic ---===//

DynamicSection::DynamicSection(Ctx &ctx)
    : SyntheticSection(ctx, ".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE,
                       ctx.arg.wordsize) {
  entsize = LLD_ELF_SIZEOF(ctx, Dyn);

  // .dynamic section is not writable on Fuchsia OS which passes -z rodynamic.
  if (ctx.arg.zRodynamic)
    flags = SHF_ALLOC;
}

// The output section .rela.dyn may include these synthetic sections:
//
// - ctx.in.relaDyn
// - ctx.in.relaPlt: this is included if a linker script places .rela.plt inside
//   .rela.dyn
//
// DT_RELASZ is the total size of the included sections.
static uint64_t addRelaSz(Ctx &ctx, const RelocationSection &relaDyn) {
  size_t size = relaDyn.size;
  if (ctx.in.relaPlt->parent == relaDyn.parent)
    size += ctx.in.relaPlt->size;
  return size;
}

// Add remaining entries to complete .dynamic contents.
std::vector<std::pair<int32_t, uint64_t>> DynamicSection::computeContents() {
  std::vector<std::pair<int32_t, uint64_t>> entries;

  auto addInt = [&](int32_t tag, uint64_t val) {
    entries.emplace_back(tag, val);
  };
  auto addInSec = [&](int32_t tag, const InputSection &sec) {
    entries.emplace_back(tag, sec.getVA());
  };

  for (StringRef s : ctx.arg.filterList)
    addInt(DT_FILTER, ctx.in.dynStrTab->addString(s));
  for (StringRef s : ctx.arg.auxiliaryList)
    addInt(DT_AUXILIARY, ctx.in.dynStrTab->addString(s));

  if (!ctx.arg.rpath.empty())
    addInt(ctx.arg.enableNewDtags ? DT_RUNPATH : DT_RPATH,
           ctx.in.dynStrTab->addString(ctx.arg.rpath));

  for (SharedFile *file : ctx.sharedFiles)
    if (file->isNeeded)
      addInt(DT_NEEDED, ctx.in.dynStrTab->addString(file->soName));

  if (!ctx.arg.soName.empty())
    addInt(DT_SONAME, ctx.in.dynStrTab->addString(ctx.arg.soName));

  // Set DT_FLAGS and DT_FLAGS_1.
  uint32_t dtFlags = 0;
  uint32_t dtFlags1 = 0;
  if (ctx.arg.bsymbolic == BsymbolicKind::All)
    dtFlags |= DF_SYMBOLIC;
  if (ctx.arg.zGlobal)
    dtFlags1 |= DF_1_GLOBAL;
  if (ctx.arg.zInitfirst)
    dtFlags1 |= DF_1_INITFIRST;
  if (ctx.arg.zInterpose)
    dtFlags1 |= DF_1_INTERPOSE;
  if (ctx.arg.zNodefaultlib)
    dtFlags1 |= DF_1_NODEFLIB;
  if (ctx.arg.zNodelete)
    dtFlags1 |= DF_1_NODELETE;
  if (ctx.arg.zNodlopen)
    dtFlags1 |= DF_1_NOOPEN;
  if (ctx.arg.pie)
    dtFlags1 |= DF_1_PIE;
  if (ctx.arg.zNow) {
    dtFlags |= DF_BIND_NOW;
    dtFlags1 |= DF_1_NOW;
  }
  if (ctx.arg.zOrigin) {
    dtFlags |= DF_ORIGIN;
    dtFlags1 |= DF_1_ORIGIN;
  }
  if (!ctx.arg.zText)
    dtFlags |= DF_TEXTREL;
  if (ctx.hasTlsIe && ctx.arg.shared)
    dtFlags |= DF_STATIC_TLS;

  if (dtFlags)
    addInt(DT_FLAGS, dtFlags);
  if (dtFlags1)
    addInt(DT_FLAGS_1, dtFlags1);

  // DT_DEBUG is a pointer to debug information used by debuggers at runtime. We
  // need it for each process, so we don't write it for DSOs. The loader writes
  // the pointer into this entry.
  //
  // DT_DEBUG is the only .dynamic entry that needs to be written to. Some
  // systems (currently only Fuchsia OS) provide other means to give the
  // debugger this information. Such systems may choose make .dynamic read-only.
  // If the target is such a system (used -z rodynamic) don't write DT_DEBUG.
  if (!ctx.arg.shared && !ctx.arg.relocatable && !ctx.arg.zRodynamic)
    addInt(DT_DEBUG, 0);

  if (ctx.in.relaDyn->isNeeded()) {
    addInSec(ctx.in.relaDyn->dynamicTag, *ctx.in.relaDyn);
    entries.emplace_back(ctx.in.relaDyn->sizeDynamicTag,
                         addRelaSz(ctx, *ctx.in.relaDyn));

    bool isRela = ctx.arg.isRela;
    addInt(isRela ? DT_RELAENT : DT_RELENT,
           isRela ? LLD_ELF_SIZEOF(ctx, Rela) : LLD_ELF_SIZEOF(ctx, Rel));

    size_t numRelativeRels = ctx.in.relaDyn->relativeCount;
    if (ctx.arg.zCombreloc && numRelativeRels)
      addInt(isRela ? DT_RELACOUNT : DT_RELCOUNT, numRelativeRels);
  }
  if (ctx.in.relrDyn && ctx.in.relrDyn->parent && ctx.in.relrDyn->isNeeded()) {
    addInSec(ctx.arg.useAndroidRelrTags ? DT_ANDROID_RELR : DT_RELR,
             *ctx.in.relrDyn);
    addInt(ctx.arg.useAndroidRelrTags ? DT_ANDROID_RELRSZ : DT_RELRSZ,
           ctx.in.relrDyn->parent->size());
    addInt(ctx.arg.useAndroidRelrTags ? DT_ANDROID_RELRENT : DT_RELRENT,
           ctx.arg.wordsize);
  }
  if (ctx.in.relrAuthDyn && ctx.in.relrAuthDyn->parent &&
      ctx.in.relrAuthDyn->isNeeded()) {
    addInSec(DT_AARCH64_AUTH_RELR, *ctx.in.relrAuthDyn);
    addInt(DT_AARCH64_AUTH_RELRSZ, ctx.in.relrAuthDyn->parent->size());
    addInt(DT_AARCH64_AUTH_RELRENT, sizeof(uint64_t));
  }
  if (ctx.in.relaPlt->isNeeded()) {
    addInSec(DT_JMPREL, *ctx.in.relaPlt);
    entries.emplace_back(DT_PLTRELSZ, ctx.in.relaPlt->size);
    // A lazy binding stub does not save the registers of a variant calling
    // convention: the tag asks the loader to bind such functions eagerly.
    const bool isRISCV = ctx.arg.emachine == EM_RISCV;
    const uint8_t variant =
        isRISCV ? uint8_t(STO_RISCV_VARIANT_CC) : STO_AARCH64_VARIANT_PCS;
    if ((ctx.arg.emachine == EM_AARCH64 || isRISCV) &&
        any_of(ctx.in.relaPlt->relocs, [&](const DynamicReloc &r) {
          return r.type == ctx.target->pltRel && r.ref.sym->stOther & variant;
        }))
      addInt(isRISCV ? DT_RISCV_VARIANT_CC : DT_AARCH64_VARIANT_PCS, 0);
    addInSec(DT_PLTGOT, *ctx.in.gotPlt);
    addInt(DT_PLTREL, ctx.arg.isRela ? DT_RELA : DT_REL);
  }

  if (ctx.arg.zMarkPlt && ctx.in.plt->isNeeded()) {
    addInSec(DT_X86_64_PLT, *ctx.in.plt);
    addInt(DT_X86_64_PLTSZ, ctx.in.plt->size);
    addInt(DT_X86_64_PLTENT, ctx.target->pltEntrySize);
  }

  if (ctx.arg.emachine == EM_AARCH64) {
    if (ctx.arg.andFeatures & GNU_PROPERTY_AARCH64_FEATURE_1_BTI)
      addInt(DT_AARCH64_BTI_PLT, 0);
    if (ctx.arg.zPacPlt)
      addInt(DT_AARCH64_PAC_PLT, 0);

    if (hasMemtag(ctx)) {
      addInt(DT_AARCH64_MEMTAG_MODE,
             ctx.arg.memtagMode == NT_MEMTAG_LEVEL_ASYNC);
      addInt(DT_AARCH64_MEMTAG_HEAP, ctx.arg.memtagHeap);
      addInt(DT_AARCH64_MEMTAG_STACK, ctx.arg.memtagStack);
      if (ctx.in.memtagGlobalDescriptors->isNeeded()) {
        addInSec(DT_AARCH64_MEMTAG_GLOBALS, *ctx.in.memtagGlobalDescriptors);
        addInt(DT_AARCH64_MEMTAG_GLOBALSSZ,
               ctx.in.memtagGlobalDescriptors->getSize());
      }
    }
  }

  addInSec(DT_SYMTAB, *ctx.in.dynSymTab);
  addInt(DT_SYMENT, LLD_ELF_SIZEOF(ctx, Sym));
  addInSec(DT_STRTAB, *ctx.in.dynStrTab);
  addInt(DT_STRSZ, ctx.in.dynStrTab->size);
  if (!ctx.arg.zText)
    addInt(DT_TEXTREL, 0);
  if (ctx.in.gnuHashTab && ctx.in.gnuHashTab->parent)
    addInSec(DT_GNU_HASH, *ctx.in.gnuHashTab);
  if (ctx.in.hashTab && ctx.in.hashTab->parent)
    addInSec(DT_HASH, *ctx.in.hashTab);

  if (ctx.out.preinitArray) {
    addInt(DT_PREINIT_ARRAY, ctx.out.preinitArray->addr);
    addInt(DT_PREINIT_ARRAYSZ, ctx.out.preinitArray->size());
  }
  if (ctx.out.initArray) {
    addInt(DT_INIT_ARRAY, ctx.out.initArray->addr);
    addInt(DT_INIT_ARRAYSZ, ctx.out.initArray->size());
  }
  if (ctx.out.finiArray) {
    addInt(DT_FINI_ARRAY, ctx.out.finiArray->addr);
    addInt(DT_FINI_ARRAYSZ, ctx.out.finiArray->size());
  }

  if (Symbol *b = ctx.symtab->find(ctx.arg.init))
    if (b->isDefined())
      addInt(DT_INIT, b->getVA(ctx));
  if (Symbol *b = ctx.symtab->find(ctx.arg.fini))
    if (b->isDefined())
      addInt(DT_FINI, b->getVA(ctx));

  if (ctx.in.verSym && ctx.in.verSym->isNeeded())
    addInSec(DT_VERSYM, *ctx.in.verSym);
  if (ctx.in.verDef && ctx.in.verDef->isLive()) {
    addInSec(DT_VERDEF, *ctx.in.verDef);
    addInt(DT_VERDEFNUM, getVerDefNum(ctx));
  }
  if (ctx.in.verNeed && ctx.in.verNeed->isNeeded()) {
    addInSec(DT_VERNEED, *ctx.in.verNeed);
    unsigned needNum = 0;
    for (SharedFile *f : ctx.sharedFiles)
      if (!f->verneedInfo.empty())
        ++needNum;
    addInt(DT_VERNEEDNUM, needNum);
  }

  // DT_PPC_GOT indicates to glibc Secure PLT is used. If DT_PPC_GOT is absent,
  // glibc assumes the old-style BSS PLT layout which we don't support.
  if (ctx.arg.emachine == EM_PPC)
    addInSec(DT_PPC_GOT, *ctx.in.got);
  // Glink dynamic tag is required by the V2 abi if the plt section isn't empty.
  if (ctx.arg.emachine == EM_PPC64 && ctx.in.plt->isNeeded()) {
    // The Glink tag points to 32 bytes before the first lazy symbol resolution
    // stub, which starts directly after the header.
    addInt(DT_PPC64_GLINK,
           ctx.in.plt->getVA() + ctx.target->pltHeaderSize - 32);
  }

  if (ctx.arg.emachine == EM_PPC64)
    addInt(DT_PPC64_OPT, ctx.target->ppc64DynamicSectionOpt);

  addInt(DT_NULL, 0);
  return entries;
}

void DynamicSection::finalizeContents() {
  if (OutputSection *sec = ctx.in.dynStrTab->parent)
    parent->link = sec->sectionIndex;
  size = computeContents().size() * entsize;
}

void DynamicSection::writeTo(uint8_t *buf, size_t) {
  invokeOnKind(ctx.arg.ekind, [&](auto e) {
    auto *p = reinterpret_cast<typename decltype(e)::Dyn *>(buf);
    for (std::pair<int32_t, uint64_t> kv : computeContents()) {
      p->d_tag = kv.first;
      p->d_un = kv.second;
      ++p;
    }
  });
}

//===--- .gnu.version_d, .gnu.version, .gnu.version_r ---===//

VersionDefinitionSection::VersionDefinitionSection(Ctx &ctx)
    : SyntheticSection(ctx, ".gnu.version_d", SHT_GNU_verdef, SHF_ALLOC,
                       sizeof(uint32_t)) {
  size = EntrySize * getVerDefNum(ctx);
}

StringRef VersionDefinitionSection::getFileDefName() {
  if (!ctx.arg.soName.empty())
    return ctx.arg.soName;
  return ctx.arg.outputFile;
}

void VersionDefinitionSection::finalizeContents() {
  fileDefNameOff = ctx.in.dynStrTab->addString(getFileDefName());
  for (const VersionDefinition &v : namedVersionDefs(ctx))
    verDefNameOffs.push_back(ctx.in.dynStrTab->addString(v.name));

  if (OutputSection *sec = ctx.in.dynStrTab->parent)
    parent->link = sec->sectionIndex;

  // sh_info should be set to the number of definitions. This fact is missed in
  // documentation, but confirmed by binutils community:
  // https://sourceware.org/ml/binutils/2014-11/msg00355.html
  parent->info = getVerDefNum(ctx);
}

void VersionDefinitionSection::writeOne(uint8_t *buf, uint32_t index,
                                        StringRef name, size_t nameOff) {
  uint16_t flags = index == 1 ? VER_FLG_BASE : 0;

  // Write a verdef.
  write16(ctx, buf, 1);                  // vd_version
  write16(ctx, buf + 2, flags);          // vd_flags
  write16(ctx, buf + 4, index);          // vd_ndx
  write16(ctx, buf + 6, 1);              // vd_cnt
  write32(ctx, buf + 8, hashSysV(name)); // vd_hash
  write32(ctx, buf + 12, 20);            // vd_aux
  write32(ctx, buf + 16, 28);            // vd_next

  // Write a veraux.
  write32(ctx, buf + 20, nameOff); // vda_name
  write32(ctx, buf + 24, 0);       // vda_next
}

void VersionDefinitionSection::writeTo(uint8_t *buf, size_t) {
  writeOne(buf, 1, getFileDefName(), fileDefNameOff);

  auto nameOffIt = verDefNameOffs.begin();
  for (const VersionDefinition &v : namedVersionDefs(ctx)) {
    buf += EntrySize;
    writeOne(buf, v.id, v.name, *nameOffIt++);
  }

  // Need to terminate the last version definition.
  write32(ctx, buf + 16, 0); // vd_next
}

// .gnu.version is a table where each entry is 2 byte long.
VersionTableSection::VersionTableSection(Ctx &ctx)
    : SyntheticSection(ctx, ".gnu.version", SHT_GNU_versym, SHF_ALLOC,
                       sizeof(uint16_t)) {
  entsize = 2;
}

void VersionTableSection::finalizeContents() {
  if (OutputSection *osec = ctx.in.dynSymTab->parent)
    parent->link = osec->sectionIndex;
  size = (ctx.in.dynSymTab->symbols.size() + 1) * 2;
}

void VersionTableSection::writeTo(uint8_t *buf, size_t) {
  invokeOnKind(ctx.arg.ekind, [&](auto e) {
    auto *p = reinterpret_cast<typename decltype(e)::Half *>(buf);
    *p++ = 0;
    for (const DynSymbolTableSection::Entry &s : ctx.in.dynSymTab->symbols)
      // Undefined symbols should use index 0 when unversioned.
      *p++ = s.sym->isUndefined() ? 0 : s.sym->versionId;
  });
}

bool VersionTableSection::isNeeded() const {
  return isLive() && (ctx.in.verDef || ctx.in.verNeed->isNeeded());
}

void elf::addVerneed(Ctx &ctx, Symbol &ss) {
  auto &file = *static_cast<SharedFile *>(ss.file);
  if (ss.versionId == VER_NDX_GLOBAL)
    return;

  if (file.verneedInfo.empty())
    file.verneedInfo.resize(file.verdefs.size());

  // Select a version identifier for the vernaux data structure, if we haven't
  // already allocated one. The verdef identifiers cover the range
  // [1..getVerDefNum(ctx)]; this causes the vernaux identifiers to start from
  // getVerDefNum(ctx)+1.
  if (file.verneedInfo[ss.versionId].id == 0)
    file.verneedInfo[ss.versionId].id = ++ctx.vernauxNum + getVerDefNum(ctx);
  file.verneedInfo[ss.versionId].weak &= ss.isWeak();

  ss.versionId = file.verneedInfo[ss.versionId].id;
}

VersionNeedSection::VersionNeedSection(Ctx &ctx)
    : SyntheticSection(ctx, ".gnu.version_r", SHT_GNU_verneed, SHF_ALLOC,
                       sizeof(uint32_t)) {}

void VersionNeedSection::finalizeContents() {
  for (SharedFile *f : ctx.sharedFiles) {
    if (f->verneedInfo.empty())
      continue;
    verneeds.emplace_back();
    Verneed &vn = verneeds.back();
    vn.nameStrTab = ctx.in.dynStrTab->addString(f->soName);
    bool isLibc = ctx.arg.relrGlibc && f->soName.starts_with("libc.so.");
    bool isGlibc2 = false;
    for (unsigned i = 0; i != f->verneedInfo.size(); ++i) {
      if (f->verneedInfo[i].id == 0)
        continue;
      // Each Verdef has one or more Verdaux entries. The first Verdaux gives
      // the version name; subsequent entries (if any) are parent versions
      // (e.g., v2 {} v1;). We only use the first one, as parent versions have
      // no rtld behavior difference in practice.
      const SharedFile::VerdefDigest &verdef = f->verdefs[i];
      StringRef ver(f->getStringTable().data() + verdef.name);
      if (isLibc && ver.starts_with("GLIBC_2."))
        isGlibc2 = true;
      vn.vernauxs.push_back({verdef.hash, f->verneedInfo[i].id,
                             f->verneedInfo[i].weak,
                             ctx.in.dynStrTab->addString(ver)});
    }
    if (isGlibc2) {
      const char *ver = "GLIBC_ABI_DT_RELR";
      vn.vernauxs.push_back({hashSysV(ver),
                             uint16_t(++ctx.vernauxNum + getVerDefNum(ctx)),
                             false, ctx.in.dynStrTab->addString(ver)});
    }
  }

  if (OutputSection *sec = ctx.in.dynStrTab->parent)
    parent->link = sec->sectionIndex;
  parent->info = verneeds.size();
  size = verneeds.size() * sizeof(Elf_Verneed) +
         ctx.vernauxNum * sizeof(Elf_Vernaux);
}

void VersionNeedSection::writeTo(uint8_t *buf, size_t) {
  // The Elf_Verneeds need to appear first, followed by the Elf_Vernauxs.
  uint8_t *verneed = buf;
  uint8_t *vernaux = buf + verneeds.size() * sizeof(Elf_Verneed);

  for (auto &vn : verneeds) {
    // Create an Elf_Verneed for this DSO.
    write16(ctx, verneed, 1);                        // vn_version
    write16(ctx, verneed + 2, vn.vernauxs.size());   // vn_cnt
    write32(ctx, verneed + 4, vn.nameStrTab);        // vn_file
    write32(ctx, verneed + 8, vernaux - verneed);    // vn_aux
    write32(ctx, verneed + 12, sizeof(Elf_Verneed)); // vn_next
    verneed += sizeof(Elf_Verneed);

    // Create the Elf_Vernauxs for this Elf_Verneed.
    for (auto &vna : vn.vernauxs) {
      write32(ctx, vernaux, vna.hash);                        // vna_hash
      write16(ctx, vernaux + 4, vna.weak ? VER_FLG_WEAK : 0); // vna_flags
      write16(ctx, vernaux + 6, vna.id);                      // vna_other
      write32(ctx, vernaux + 8, vna.nameStrTab);              // vna_name
      write32(ctx, vernaux + 12, sizeof(Elf_Vernaux));        // vna_next
      vernaux += sizeof(Elf_Vernaux);
    }
    write32(ctx, vernaux - sizeof(Elf_Vernaux) + 12, 0);
  }
  write32(ctx, verneed - sizeof(Elf_Verneed) + 12, 0);
}

bool VersionNeedSection::isNeeded() const {
  return isLive() && ctx.vernauxNum != 0;
}

//===--- .plt ---===//

PltSection::PltSection(Ctx &ctx)
    : SyntheticSection(
          ctx,
          // On x86 when IBT is enabled, this section contains the
          // second PLT (lazy symbol resolvers).
          (ctx.arg.emachine == EM_386 || ctx.arg.emachine == EM_X86_64) &&
                  (ctx.arg.andFeatures & GNU_PROPERTY_X86_FEATURE_1_IBT)
              ? ".plt.sec"
              : ".plt",
          SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 16),
      headerSize(ctx.target->pltHeaderSize) {
  size = headerSize;
  // On AArch64, PLT entries only do loads from the .got.plt section, so the
  // .plt section can be marked with the SHF_AARCH64_PURECODE section flag.
  if (ctx.arg.emachine == EM_AARCH64)
    flags |= SHF_AARCH64_PURECODE;

  // On PowerPC, this section contains lazy symbol resolvers; PPC32 appends
  // PLTresolve.
  if (ctx.arg.emachine == EM_PPC || ctx.arg.emachine == EM_PPC64) {
    nameData = ".glink";
    setAddralign(4);
    if (ctx.arg.emachine == EM_PPC)
      footerSize = 64;
  }
}

void PltSection::writeTo(uint8_t *buf, size_t) {
  // At beginning of PLT, we have code to call the dynamic
  // linker to resolve dynsyms at runtime. Write such code.
  ctx.target->writePltHeader(buf);
  size_t off = headerSize;

  for (const Symbol *sym : entries) {
    ctx.target->writePlt(buf + off, *sym, getVA() + off);
    off += ctx.target->pltEntrySize;
  }
}

void PltSection::addEntry(Symbol &sym) {
  ctx.symAux[sym.auxIdx].pltIdx = entries.size();
  entries.push_back(&sym);
  size = headerSize + entries.size() * ctx.target->pltEntrySize + footerSize;
  // 16 is the header size of .plt.
  if (ctx.in.ibtPlt)
    ctx.in.ibtPlt->size = 16 + entries.size() * ctx.target->pltEntrySize;
}

bool PltSection::isNeeded() const {
  // For -z retpolineplt, .iplt needs the .plt header.
  return !entries.empty() || (ctx.arg.zRetpolineplt && ctx.in.iplt->isNeeded());
}

IBTPltSection::IBTPltSection(Ctx &ctx)
    : SyntheticSection(ctx, ".plt", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR,
                       16) {}

void IBTPltSection::writeTo(uint8_t *buf, size_t) {
  ctx.target->writeIBTPlt(buf, ctx.in.plt->getNumEntries());
}

bool IBTPltSection::isNeeded() const { return ctx.in.plt->getNumEntries() > 0; }
