// Command line, input files, archives, linker scripts, and the digest: one pass over the metadata of each file.
#define XXH_INLINE_ALL
#include "InputFiles.h"
#include <algorithm>
#include <cstdlib>
#include <cxxabi.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <xxhash.h>

Options opt;
std::vector<ObjFile *> objs(1);
std::vector<DsoFile *> dsos;
std::vector<InputItem> items;
std::vector<string> dependencies;
SymKey *symKeys;
u32 *symState;
SymDef *symDef;
atomic<u16> *symFlags;
Sec **symSec;
u64 *symVA;
u32 symBound;
static u64 inputBytes;

// Output section classes

static const char *const knownClasses[] = {".text",       ".rodata",     ".data.rel.ro",   ".data",
                                           ".bss",        ".bss.rel.ro", ".tbss",          ".tdata",
                                           ".init_array", ".fini_array", ".preinit_array", ".gcc_except_table",
                                           ".eh_frame",   ".comment",    ".init",          ".fini"};
static std::vector<string> classNames(std::begin(knownClasses), std::end(knownClasses));
static Mutex classMutex;

u32 numClasses() { return classNames.size(); }
string_view className(u32 c) { return classNames[c]; }

static bool isSectionPrefix(string_view prefix, string_view name) {
  return name.starts_with(prefix) && (name.size() == prefix.size() || name[prefix.size()] == '.');
}

static u32 internClass(string_view name) {
  for (string_view p :
       {".ltext", ".ldata", ".lrodata", ".lbss", ".sbss", ".sdata", ".srodata", ".gnu.build.attributes"})
    if (isSectionPrefix(p, name))
      name = p;
  classMutex.lock();
  u32 c = std::find(classNames.begin(), classNames.end(), name) - classNames.begin();
  if (c == classNames.size())
    classNames.emplace_back(name);
  classMutex.unlock();
  return c;
}

// The names of sections are followed by at least 16 readable bytes.
template <size_t N> static bool startsWith(const char *s, const char (&p)[N]) { return !memcmp(s, p, N - 1); }
template <size_t N> static bool isPrefix(const char *s, const char (&p)[N]) {
  return startsWith(s, p) && (!s[N - 1] || s[N - 1] == '.');
}
template <size_t N> static bool isName(const char *s, const char (&p)[N]) { return !memcmp(s, p, N); }

static u32 classify(const char *s) {
  if (s[0] == '.')
    switch (s[1]) {
    case 't':
      if (isPrefix(s, ".text"))
        return OText;
      if (isPrefix(s, ".tbss"))
        return OTbss;
      if (isPrefix(s, ".tdata"))
        return OTdata;
      break;
    case 'r':
      if (isPrefix(s, ".rodata"))
        return ORodata;
      break;
    case 'd':
      if (isPrefix(s, ".data"))
        return isPrefix(s, ".data.rel.ro") ? ODataRelRo : OData;
      break;
    case 'b':
      if (isPrefix(s, ".bss"))
        return isPrefix(s, ".bss.rel.ro") ? OBssRelRo : OBss;
      break;
    case 'g':
      if (startsWith(s, ".gcc_except_tab") && isPrefix(s + 15, "le"))
        return OGccExceptTable;
      break;
    case 'e':
      if (isName(s, ".eh_frame"))
        return OEhFrame;
      break;
    case 'i':
      if (isPrefix(s, ".init_array"))
        return OInitArray;
      break;
    case 'f':
      if (isPrefix(s, ".fini_array"))
        return OFiniArray;
      break;
    case 'c':
      if (isName(s, ".comment"))
        return OComment;
      break;
    }
  return internClass(s);
}

// Names

static atomic<u32> *buckets;
static u32 bucketMask;
static atomic<u32> nextId{1};
static thread_local u32 idsNext, idsEnd;
static constexpr u32 idBatch = 256;

static u32 newId() {
  if (idsNext == idsEnd) {
    idsNext = nextId.fetch_add(idBatch, relaxed);
    idsEnd = idsNext + idBatch;
    if (idsEnd > symBound)
      fatal("too many symbols");
  }
  return idsNext++;
}

static u32 lookup(const char *p, u32 len, u32 tag, u32 id, u32 end) {
  for (; id != end; id = symKeys[id].next.load(relaxed)) {
    SymKey &k = symKeys[id];
    if (k.name >> 48 == tag && k.len == len && !memcmp((char *)(k.name << 16 >> 16), p, len))
      return id;
  }
  return 0;
}

static u32 intern(const char *p, u32 len, u64 hash) {
  atomic<u32> &bucket = buckets[hash & bucketMask];
  u32 tag = hash >> 48, end = 0, mine = 0;
  u32 head = bucket.load(acquire);
  for (;;) {
    if (u32 id = lookup(p, len, tag, head, end)) {
      if (mine)
        --idsNext;
      return id;
    }
    if (!mine) {
      mine = newId();
      symKeys[mine].name = u64(tag) << 48 | u64(p);
      symKeys[mine].len = len;
    }
    symKeys[mine].next.store(head, relaxed);
    end = head;
    if (bucket.compare_exchange_strong(head, mine, release, acquire))
      return mine;
  }
}

u32 intern(string_view s) { return intern(s.data(), s.size(), XXH3_64bits(s.data(), s.size())); }
u32 findSymbol(string_view s) {
  u64 hash = XXH3_64bits(s.data(), s.size());
  return lookup(s.data(), s.size(), hash >> 48, buckets[hash & bucketMask].load(acquire), 0);
}

struct Name {
  const char *p;
  u32 len;
  u64 hash;
  u32 *out;
};
constexpr u32 nameBatch = 32;

// Interleaves the cache misses of up to nameBatch lookups.
static void internBatch(Name *b, u32 n) {
  for (u32 i = 0; i < n; ++i) {
    b[i].hash = XXH3_64bits(b[i].p, b[i].len);
    prefetch(&buckets[b[i].hash & bucketMask]);
  }
  for (u32 i = 0; i < n; ++i)
    prefetch(&symKeys[buckets[b[i].hash & bucketMask].load(acquire)]);
  for (u32 i = 0; i < n; ++i) {
    u32 id = buckets[b[i].hash & bucketMask].load(acquire);
    if (id && symKeys[id].name >> 48 == b[i].hash >> 48)
      prefetch((char *)(symKeys[id].name << 16 >> 16));
  }
  for (u32 i = 0; i < n; ++i)
    *b[i].out = intern(b[i].p, b[i].len, b[i].hash);
}

// The length of a name, and whether it contains '@'. Reads whole aligned blocks.
[[gnu::no_sanitize("address")]] static inline u32 scanName(const char *s, bool &at) {
  const __m128i zero = _mm_setzero_si128(), ats = _mm_set1_epi8('@');
  u32 shift = u64(s) & 15, seen = 0;
  const char *p = s - shift;
  u32 valid = 0xffffu << shift;
  for (;; p += 16, valid = 0xffff) {
    __m128i v = _mm_load_si128((const __m128i *)p);
    u32 z = _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) & valid;
    u32 a = _mm_movemask_epi8(_mm_cmpeq_epi8(v, ats)) & valid;
    if (z) {
      seen |= a & (z ^ (z - 1));
      at = seen;
      return p + __builtin_ctz(z) - s;
    }
    seen |= a;
  }
}

string demangle(string_view name) {
  string s(name);
  if (s.starts_with("_Z")) {
    int status;
    if (char *d = abi::__cxa_demangle(s.c_str(), nullptr, nullptr, &status)) {
      s = d;
      free(d);
    }
  }
  return s;
}

// Digest

string ObjFile::secName(const Sec *s) const {
  u32 i = std::find(secIdx, secIdx + numShdrs, indexOf(s)) - secIdx;
  return shstrtab + shdrs[i].name;
}

static bool inFile(u64 off, u64 size, u64 fileSize) { return off <= fileSize && size <= fileSize - off; }

// Returns a string table that ends with a null and has 16 readable bytes after it.
static const char *stringTable(const u8 *data, u64 size, const Shdr &sh) {
  if (!inFile(sh.offset, sh.size, size) || !sh.size || data[sh.offset + sh.size - 1])
    return nullptr;
  if (sh.offset + sh.size + 16 <= size)
    return (const char *)data + sh.offset;
  char *copy = alloc<char>(sh.size + 16);
  memcpy(copy, data + sh.offset, sh.size);
  return copy;
}

static u32 readGnuProperty(const u8 *p, const u8 *end) {
  u32 features = 0;
  while (end - p >= 16) {
    u32 nameSize = read<u32>(p), descSize = read<u32>(p + 4), type = read<u32>(p + 8);
    const u8 *d = p + 12 + alignTo(nameSize, 4), *next = p + alignTo(12 + alignTo(nameSize, 4) + descSize, 8);
    if (next > end)
      break;
    if (type == NT_GNU_PROPERTY_TYPE_0 && nameSize == 4 && !memcmp(p + 12, "GNU", 4))
      for (const u8 *e = d + descSize; e - d >= 8; d += 8 + alignTo(read<u32>(d + 4), 8))
        if (read<u32>(d) == GNU_PROPERTY_X86_FEATURE_1_AND && read<u32>(d + 4) >= 4 && e - d >= 12)
          features |= read<u32>(d + 8);
    p = next;
  }
  return features;
}

constexpr u32 shtLlvmCallGraphProfile = 0x6fff4c09, shtCrel = 0x40000014;

static void fail(ObjFile &f, const string &what) {
  if (!f.problem)
    f.problem = save(what + " is not supported yet").data();
}

// Fills f.secs. Returns what is invalid, or null.
static const char *digestSections(ObjFile &f) {
  u32 n = f.numShdrs, numGroups = 0, numMerges = 0;
  const char *names = f.shstrtab;
  f.secIdx = alloc<u32>(n);
  f.secs = alloc<Sec>(n + firstSec);
  u32 num = firstSec;
  for (u32 i = 1; i < n; ++i) {
    const Shdr &sh = f.shdrs[i];
    u32 type = sh.type;
    if (type == SHT_RELA || type == SHT_NULL || type == SHT_STRTAB)
      continue;
    if (type == SHT_GROUP) {
      ++numGroups;
      f.secIdx[i] = discardedSec;
      continue;
    }
    if (type == SHT_SYMTAB) {
      if (f.syms)
        return "more than one symbol table";
      if (!inFile(sh.offset, sh.size, f.size) || sh.link >= n || sh.info > sh.size / sizeof(ElfSym))
        return "invalid symbol table";
      f.syms = (const ElfSym *)(f.data + sh.offset);
      f.numSyms = sh.size / sizeof(ElfSym);
      f.firstGlobal = sh.info;
      if (!(f.strtab = stringTable(f.data, f.size, f.shdrs[sh.link])))
        return "invalid string table";
      f.strtabSize = f.shdrs[sh.link].size;
      continue;
    }
    if (type == SHT_REL || type == shtCrel || type == SHT_SYMTAB_SHNDX) {
      fail(f, type == SHT_SYMTAB_SHNDX ? "SHT_SYMTAB_SHNDX" : type == SHT_REL ? "SHT_REL" : "SHT_CREL");
      continue;
    }
    const char *name = names + sh.name;
    if (type == SHT_X86_64_UNWIND && !strcmp(name, ".eh_frame"))
      type = SHT_PROGBITS;
    u64 shf = sh.flags;
    if (shf & SHF_EXCLUDE) {
      if (type == shtLlvmCallGraphProfile)
        fail(f, ".llvm.call-graph-profile");
      f.secIdx[i] = discardedSec;
      continue;
    }
    if (!inFile(sh.offset, type == SHT_NOBITS ? 0 : sh.size, f.size))
      return "a section extends past the end of the file";
    if (name[0] == '.' && name[1] == 'n') {
      bool stack = isName(name, ".note.GNU-stack"), property = !strcmp(name, ".note.gnu.property"),
           split = !strcmp(name, ".note.GNU-split-stack");
      if (stack || property || split || !strcmp(name, ".note.GNU-no-split-stack") ||
          !strcmp(name, ".note.gnu.build-id")) {
        if (stack && shf & SHF_EXECINSTR)
          fail(f, "an executable stack");
        if (split)
          fail(f, "-fsplit-stack");
        if (property)
          f.features |= readGnuProperty(f.data + sh.offset, f.data + sh.offset + sh.size);
        f.secIdx[i] = discardedSec;
        continue;
      }
    }

    Sec &s = f.secs[num];
    s.off = sh.offset;
    s.size = sh.size;
    s.file = f.id;
    s.osec = classify(name);
    s.entsize = sh.entsize;
    s.p2align = sh.addralign ? __builtin_ctzll(sh.addralign) : 0;
    s.type = type;
    if (type == shtSframe)
      s.type = sframeType;
    else if (!mergesToProgbits(type))
      fail(f, "section type " + hex(type) + " of " + name);
    if (sh.size > UINT32_MAX || sh.entsize > UINT16_MAX || (sh.addralign & (sh.addralign - 1)) ||
        sh.addralign > UINT32_MAX)
      fail(f, "the size or alignment of a section");
    if (shf &
        ~u64(SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR | SHF_MERGE | SHF_STRINGS | SHF_INFO_LINK | SHF_GROUP | SHF_TLS))
      fail(f, shf & SHF_COMPRESSED   ? "SHF_COMPRESSED"
              : shf & SHF_LINK_ORDER ? "SHF_LINK_ORDER"
              : shf & SHF_GNU_RETAIN ? "SHF_GNU_RETAIN"
                                     : "a section flag");
    u16 flags = (shf & SHF_ALLOC ? SAlloc : 0) | (shf & SHF_WRITE ? SWrite : 0) | (shf & SHF_EXECINSTR ? SExec : 0) |
                (shf & SHF_TLS ? STls : 0) | (shf & SHF_MERGE ? SMerge : 0) | (shf & SHF_STRINGS ? SStrings : 0) |
                (type == SHT_NOBITS ? SNobits : 0);
    if (s.osec == OEhFrame) {
      flags |= SEh;
    } else if (flags & SMerge && sh.size && sh.entsize) {
      flags |= SPieces;
      ++numMerges;
      if (sh.size % sh.entsize || flags & (SWrite | SNobits))
        fail(f, "a SHF_MERGE section that is writable or has a partial entry");
    }
    if (type >= SHT_INIT_ARRAY && type <= SHT_PREINIT_ARRAY)
      flags |= SRoot;
    if (s.osec >= numKnownClasses || s.osec == OInitArray || s.osec == OInit || s.osec == OFini) {
      if (isName(name, ".init") || isName(name, ".fini") || startsWith(name, ".init_array") || isName(name, ".jcr"))
        flags |= SRoot;
      if (startsWith(name, ".ctors") || startsWith(name, ".dtors"))
        fail(f, ".ctors");
      if (startsWith(name, "__libc_") && opt.gcSections)
        fail(f, "a section named __libc_*");
    }
    s.flags = flags;
    f.secIdx[i] = num++;
  }
  f.numSecs = num;
  f.state = alloc<atomic<u8>>(num);
  f.state[discardedSec].store(Discarded, relaxed);
  f.secOff = alloc<u64>(num);

  f.groups.reserve(numGroups);
  for (u32 i = 1; i < n; ++i) {
    const Shdr &sh = f.shdrs[i];
    if (likely(sh.type == SHT_PROGBITS))
      continue;
    if (sh.type == SHT_RELA) {
      if (sh.flags & SHF_EXCLUDE || sh.info >= n || f.secIdx[sh.info] < firstSec || !sh.size)
        continue;
      Sec &s = f.secs[f.secIdx[sh.info]];
      if (!inFile(sh.offset, sh.size, f.size))
        return "a section extends past the end of the file";
      if (s.numRel)
        fail(f, "a section with more than one relocation section");
      if (!(s.flags & SAlloc))
        fail(f, "a relocation in a section without SHF_ALLOC");
      if (s.flags & SPieces) {
        s.flags &= ~SPieces;
        --numMerges;
      }
      s.relOff = sh.offset;
      s.numRel = sh.size / sizeof(Rela);
    } else if (sh.type == SHT_GROUP) {
      if (!inFile(sh.offset, sh.size, f.size) || sh.size < 4 || sh.info >= f.numSyms)
        return "invalid section group";
      const u8 *w = f.data + sh.offset;
      u32 flag = read<u32>(w), num = sh.size / 4 - 1, head = 0, prev = 0;
      if (flag > GRP_COMDAT)
        fail(f, "a section group flag");
      bool hasAlloc = false;
      for (u32 k = 1; k <= num; ++k) {
        u32 m = read<u32>(w + 4 * k);
        if (m >= n)
          return "invalid section group";
        hasAlloc |= f.secs[f.secIdx[m]].flags & SAlloc;
      }
      for (u32 k = 1; hasAlloc && k <= num; ++k)
        if (u32 s = f.secIdx[read<u32>(w + 4 * k)]; s >= firstSec) {
          (prev ? f.secs[prev].group : head) = s;
          prev = s;
        }
      if (prev)
        f.secs[prev].group = head;
      // The signature becomes a symbol id once the symbols have theirs.
      f.groups.push({flag ? u32(sh.info) : 0, true, u32(sh.offset + 4), num});
    }
  }

  f.merges.reserve(numMerges);
  for (Sec *s = f.secs + firstSec, *e = f.secs + num; s != e; ++s) {
    if (s->type == SHT_NOTE && !s->group)
      s->flags |= SRoot;
    if (s->flags & SPieces) {
      s->relOff = f.merges.n;
      f.merges.push({s, 0, 0, nullptr, nullptr, nullptr, 0, 0});
    } else if (s->flags & SEh)
      f.ehs.push({s, {}, {}});
  }
  return nullptr;
}

static const char *digestSymbols(ObjFile &f) {
  u32 first = f.firstGlobal, numGlobals = f.numSyms - first;

  f.localLen = alloc<u16>(first);
  f.localVA = alloc<u64>(first);
  bool at = false;
  for (u32 i = 0; i < first; ++i) {
    const ElfSym &sym = f.syms[i];
    if (sym.name >= f.strtabSize)
      return "invalid symbol name";
    u32 shndx = sym.shndx;
    if (shndx < SHN_LORESERVE ? shndx >= f.numShdrs : shndx != SHN_ABS)
      return "invalid section index";
    f.hasFile |= sym.type() == STT_FILE;
    if (sym.type() == STT_GNU_IFUNC)
      fail(f, "STT_GNU_IFUNC");
    f.localLen[i] = noName;
    if (sym.type() == STT_SECTION || shndx == SHN_UNDEF)
      continue;
    const char *name = f.strtab + sym.name;
    if (name[0] == '.' && name[1] == 'L' && shndx < SHN_LORESERVE && f.secs[f.secIdx[shndx]].flags & SMerge)
      continue;
    u32 len = scanName(name, at);
    if (len >= noName)
      fail(f, "a symbol name longer than 65534 bytes");
    f.localLen[i] = len;
  }

  f.symId = alloc<u32>(numGlobals);
  f.symInfo = alloc<u8>(numGlobals);
  Name batch[nameBatch];
  u32 k = 0;
  for (u32 i = 0; i < numGlobals; ++i) {
    const ElfSym &sym = f.syms[first + i];
    if (sym.name >= f.strtabSize)
      return "invalid symbol name";
    u32 shndx = sym.shndx, bind = sym.binding(), type = sym.type();
    if (bind != STB_GLOBAL && bind != STB_WEAK && bind != STB_GNU_UNIQUE)
      return "invalid symbol binding";
    f.symInfo[i] = (sym.other & 3) |
                   (bind == STB_WEAK         ? IWeak
                    : bind == STB_GNU_UNIQUE ? IUnique
                                             : 0) |
                   (shndx != SHN_UNDEF ? IDefined : 0) | (type == STT_TLS ? ITls : 0);
    if (sym.other & ~3)
      fail(f, "a value of st_other");
    if (shndx >= SHN_LORESERVE) {
      if (shndx == SHN_COMMON)
        fail(f, "a common symbol");
      else if (shndx != SHN_ABS)
        return "invalid section index";
      f.symInfo[i] |= IAbs;
    } else if (shndx >= f.numShdrs)
      return "invalid section index";
    if (type == STT_GNU_IFUNC || type == STT_COMMON)
      fail(f, type == STT_COMMON ? "a common symbol" : "STT_GNU_IFUNC");
    Name &nm = batch[k++];
    nm.p = f.strtab + sym.name;
    nm.len = scanName(nm.p, at);
    nm.out = &f.symId[i];
    if (at)
      fail(f, "a versioned symbol");
    if (k == nameBatch) {
      internBatch(batch, k);
      k = 0;
    }
  }
  internBatch(batch, k);
  for (Group &g : f.groups)
    if (g.sig)
      g.sig = g.sig >= first ? f.symId[g.sig - first] : intern(string_view(f.strtab + f.syms[g.sig].name));
  return nullptr;
}

static const char *digest(ObjFile &f) {
  const Ehdr &eh = *(const Ehdr *)f.data;
  if (f.size < sizeof(Ehdr) || eh.ident[EI_CLASS] != ELFCLASS64 || eh.ident[EI_DATA] != ELFDATA2LSB ||
      eh.machine != EM_X86_64)
    return "a file for another machine than elf_x86_64 is not supported yet";
  if (f.size > UINT32_MAX)
    return "a file of 4 GiB or more is not supported yet";
  if (!eh.shoff)
    return nullptr;
  if (eh.shentsize != sizeof(Shdr) || !inFile(eh.shoff, sizeof(Shdr), f.size))
    return "invalid section headers";
  f.shdrs = (const Shdr *)(f.data + eh.shoff);
  f.numShdrs = eh.shnum ? eh.shnum : f.shdrs[0].size;
  u32 names = eh.shstrndx == SHN_XINDEX ? u32(f.shdrs[0].link) : eh.shstrndx;
  if (!inFile(eh.shoff, u64(f.numShdrs) * sizeof(Shdr), f.size) || names >= f.numShdrs ||
      !(f.shstrtab = stringTable(f.data, f.size, f.shdrs[names])))
    return "invalid section headers";
  // Section names are visited in random order: read them once in memory order.
  u64 namesSize = f.shdrs[names].size;
  for (u64 i = 0; i < namesSize; i += 64)
    (void)*(volatile const char *)(f.shstrtab + i);
  for (u32 i = 0; i < f.numShdrs; ++i)
    if (f.shdrs[i].name >= namesSize)
      return "invalid section name";
  if (const char *problem = digestSections(f))
    return problem;
  return f.syms ? digestSymbols(f) : nullptr;
}

static const char *digest(DsoFile &f) {
  const Ehdr &eh = *(const Ehdr *)f.data;
  if (f.size < sizeof(Ehdr) || eh.ident[EI_CLASS] != ELFCLASS64 || eh.machine != EM_X86_64 ||
      !inFile(eh.shoff, u64(eh.shnum) * sizeof(Shdr), f.size))
    return "invalid shared library";
  const Shdr *shdrs = (const Shdr *)(f.data + eh.shoff), *verdef = nullptr, *verneed = nullptr, *dynamic = nullptr;
  for (u32 i = 0; i < eh.shnum; ++i) {
    const Shdr &sh = shdrs[i];
    if (sh.type != SHT_NOBITS && !inFile(sh.offset, sh.size, f.size))
      return "invalid shared library";
    if (sh.type == SHT_DYNSYM) {
      f.syms = (const ElfSym *)(f.data + sh.offset);
      f.numSyms = sh.size / sizeof(ElfSym);
      f.firstGlobal = sh.info;
      if (sh.link >= eh.shnum || !(f.strtab = stringTable(f.data, f.size, shdrs[sh.link])))
        return "invalid shared library";
    } else if (sh.type == SHT_GNU_versym)
      f.versym = (const u16 *)(f.data + sh.offset);
    else if (sh.type == SHT_GNU_verdef)
      verdef = &sh;
    else if (sh.type == SHT_GNU_verneed)
      verneed = &sh;
    else if (sh.type == SHT_DYNAMIC)
      dynamic = &sh;
  }
  if (!f.syms || !dynamic)
    return "a shared library without .dynsym or .dynamic";
  for (u64 i = 0; i < dynamic->size / 16; ++i) {
    const u8 *d = f.data + dynamic->offset + 16 * i;
    if (read<u64>(d) == DT_NEEDED)
      f.dtNeeded.push(f.strtab + read<u64>(d + 8));
    else if (read<u64>(d) == DT_SONAME)
      f.soname = f.strtab + read<u64>(d + 8);
  }
  auto set = [](Vec<const char *> &v, u32 idx, const char *name) {
    while (v.n <= idx)
      v.push(nullptr);
    v[idx] = name;
  };
  if (verdef) {
    const u8 *p = f.data + verdef->offset;
    for (u32 i = 0; i < verdef->info; ++i) {
      const Elf64_Verdef d = read<Elf64_Verdef>(p);
      set(f.verdefs, d.vd_ndx, f.strtab + read<u32>(p + d.vd_aux));
      p += d.vd_next;
    }
  }
  if (verneed) {
    const u8 *p = f.data + verneed->offset;
    for (u32 i = 0; i < verneed->info; ++i) {
      const Elf64_Verneed d = read<Elf64_Verneed>(p);
      const u8 *a = p + d.vn_aux;
      for (u32 j = 0; j < d.vn_cnt; ++j) {
        const Elf64_Vernaux x = read<Elf64_Vernaux>(a);
        set(f.verneeds, x.vna_other & 0x7fff, f.strtab + x.vna_name);
        a += x.vna_next;
      }
      p += d.vn_next;
    }
  }

  f.symId = alloc<u32>(f.numSyms - f.firstGlobal);
  Name batch[nameBatch];
  u32 k = 0;
  bool at;
  for (u32 i = f.firstGlobal; i < f.numSyms; ++i) {
    const ElfSym &sym = f.syms[i];
    u16 ver = f.versionOf(i);
    // foo@VERSION: objects cannot refer to it, they have no versioned symbols.
    if (sym.shndx == SHN_UNDEF ? ver > VER_NDX_GLOBAL : ver & 0x8000)
      continue;
    const char *name = f.strtab + sym.name;
    batch[k++] = {name, scanName(name, at), 0, &f.symId[i - f.firstGlobal]};
    if (k == nameBatch) {
      internBatch(batch, k);
      k = 0;
    }
  }
  internBatch(batch, k);
  return nullptr;
}

// Digest order: shared libraries first, one of them would otherwise be the last to finish.
static atomic<u32> nextDigest;

bool digestNext() {
  for (u32 i; (i = nextDigest.fetch_add(1, relaxed)) < dsos.size() + objs.size() - 1;) {
    if (i < dsos.size() ? digestNow(*dsos[i]) : digestNow(*objs[i - dsos.size() + 1]))
      return true;
  }
  return false;
}

template <class T> bool digestNow(T &f) {
  u8 free = 0;
  if (f.digestState.load(relaxed) || !f.digestState.compare_exchange_strong(free, 1, relaxed))
    return false;
  if (const char *problem = digest(f))
    fatal(f.name() + ": " + problem);
  f.digestState.store(2, release);
  return true;
}
template bool digestNow(ObjFile &);
template bool digestNow(DsoFile &);

// Files

struct Mapped {
  string path;
  const u8 *data = nullptr;
  u64 size = 0;
  int error = 0;
  std::vector<ObjFile *> members; // of an archive
};

static void mapFile(Mapped &m) {
  int fd = open(m.path.c_str(), O_RDONLY | O_CLOEXEC);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) {
    m.error = errno;
    return;
  }
  m.size = st.st_size;
  if (S_ISDIR(st.st_mode))
    m.error = EISDIR;
  else if (m.size <= 32768 || !S_ISREG(st.st_mode)) {
    // mmap contends on a lock of the process.
    u8 *p = alloc<u8>(m.size + 16);
    u64 n = 0;
    for (ssize_t r; n < m.size && (r = read(fd, p + n, m.size - n)) > 0;)
      n += r;
    m.data = p;
    m.size = n;
  } else {
    void *p = mmap(nullptr, m.size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED)
      m.error = errno;
    m.data = (const u8 *)p;
  }
  close(fd);
}

struct Arg {
  string name; // a path, or the name of a library
  bool isLibrary, asNeeded, wholeArchive;
  Mapped file;
};

static bool exists(const string &p) { return !access(p.c_str(), F_OK); }
static string chrooted(const string &p) { return !opt.chroot.empty() && p[0] == '/' ? opt.chroot + p : p; }

static ObjFile *newObj(const u8 *data, u64 size, string_view path, string_view member) {
  ObjFile *f = new (alloc<ObjFile>()) ObjFile{};
  f->data = data;
  f->size = size;
  f->path = path;
  f->member = member;
  return f;
}

static bool isArchive(const Mapped &m) { return m.size >= 8 && !memcmp(m.data, "!<arch>\n", 8); }

static void readMembers(Mapped &m) {
  string_view path = save(m.path);
  const char *base = (const char *)m.data;
  string_view longNames;
  for (u64 pos = 8; pos + 60 <= m.size;) {
    const char *h = base + pos;
    u64 size = strtoull(string(h + 48, 10).c_str(), nullptr, 10);
    pos += 60;
    if (size > m.size - pos)
      fatal(m.path + ": truncated archive");
    string_view name(h, 16), data(base + pos, size);
    pos += size + (size & 1);
    if (name.starts_with("// ")) {
      longNames = data;
      continue;
    }
    if (name.starts_with("/ ") || name.starts_with("/SYM64/"))
      continue;
    if (name[0] == '/') {
      u64 off = strtoull(string(name.substr(1)).c_str(), nullptr, 10);
      if (off >= longNames.size())
        fatal(m.path + ": invalid archive member name");
      name = longNames.substr(off);
      name = name.substr(0, name.find('\n'));
    }
    if (size_t e = name.find_last_of('/');
        e != string_view::npos && name.find_first_not_of(' ', e + 1) == string_view::npos)
      name = name.substr(0, e);
    // The size of a member that is no object file is 0.
    bool isObj = size >= 20 && data.starts_with(ELFMAG) && data[16] == ET_REL;
    m.members.push_back(newObj((const u8 *)data.data(), isObj ? size : 0, path, name));
  }
}

static void openArg(Arg &a) {
  string path = a.name;
  if (a.isLibrary) {
    path.clear();
    for (const string &dir : opt.searchPaths) {
      string base = dir + (dir.ends_with('/') ? "" : "/");
      if (a.name[0] == ':') {
        if (exists(base + a.name.substr(1)))
          path = base + a.name.substr(1);
      } else {
        for (const char *ext : {".so", ".a"})
          if (path.empty() && exists(base + "lib" + a.name + ext))
            path = base + "lib" + a.name + ext;
      }
      if (!path.empty())
        break;
    }
    if (path.empty())
      fatal("unable to find library -l" + a.name);
  }
  a.file.path = chrooted(path);
  mapFile(a.file);
  if (!a.file.error && isArchive(a.file))
    readMembers(a.file);
}

static std::unordered_map<string, std::vector<u32>> archives; // lazy members by path

static u32 addObj(ObjFile *f) {
  f->id = objs.size();
  objs.push_back(f);
  return f->id;
}

static void addFile(Arg &a);

static void readScript(const Arg &a) {
  string_view s((const char *)a.file.data, a.file.size);
  bool asNeeded = a.asNeeded;
  auto next = [&]() -> string_view {
    for (;;) {
      size_t i = s.find_first_not_of(" \t\r\n;");
      s.remove_prefix(std::min(i, s.size()));
      if (!s.starts_with("/*"))
        break;
      i = s.find("*/");
      if (i == string_view::npos)
        fatal(a.file.path + ": unclosed comment");
      s.remove_prefix(i + 2);
    }
    size_t n = s.empty()             ? 0
               : strchr("(),", s[0]) ? 1
               : s[0] == '"'         ? s.find('"', 1) + 1
                                     : std::min(s.find_first_of("(),; \t\r\n"), s.size());
    string_view tok = s.substr(0, n);
    s.remove_prefix(n);
    return tok;
  };
  auto expect = [&](string_view want) {
    if (string_view t = next(); t != want)
      fatal(a.file.path + ": " + str(want) + " expected, but got " + str(t));
  };
  auto add = [&](string_view tok) {
    if (tok.starts_with('"'))
      tok = tok.substr(1, tok.size() - 2);
    Arg b{str(tok), false, asNeeded, a.wholeArchive, {}};
    if (tok.starts_with("-l")) {
      b.name = tok.substr(2);
      b.isLibrary = true;
    } else if (tok[0] != '/') {
      size_t slash = a.file.path.rfind('/');
      string near = slash == string::npos ? b.name : a.file.path.substr(0, slash + 1) + b.name;
      if (exists(near))
        b.name = near;
      else if (!exists(b.name)) {
        b.isLibrary = true;
        b.name = ":" + b.name;
      }
    }
    openArg(b);
    addFile(b);
  };
  for (string_view tok; !(tok = next()).empty();) {
    if (tok == "OUTPUT_FORMAT") {
      expect("(");
      if (string_view t = next(); t != "elf64-x86-64")
        unsupported(a.file.path + ": OUTPUT_FORMAT(" + str(t) + ")");
      expect(")");
    } else if (tok == "GROUP" || tok == "INPUT") {
      expect("(");
      for (int depth = 1; depth;) {
        tok = next();
        if (tok.empty())
          fatal(a.file.path + ": unexpected end of file");
        if (tok == "AS_NEEDED" && depth == 1) {
          expect("(");
          asNeeded = true;
          ++depth;
        } else if (tok == ")") {
          asNeeded = a.asNeeded;
          --depth;
        } else if (tok != ",")
          add(tok);
      }
    } else
      unsupported(a.file.path + ": linker script command " + str(tok));
  }
}

static void addFile(Arg &a) {
  Mapped &m = a.file;
  if (m.error)
    fatal("cannot open " + m.path + ": " + strerror(m.error));
  if (std::find(dependencies.begin(), dependencies.end(), m.path) == dependencies.end())
    dependencies.push_back(m.path);
  string_view head((const char *)m.data, std::min<u64>(m.size, 20)), path = save(m.path);
  if (head.starts_with("!<thin>\n"))
    unsupported(m.path + ": thin archive");
  if (isArchive(m)) {
    std::vector<u32> &shared = archives[m.path];
    std::vector<u32> members;
    if (shared.empty() || a.wholeArchive) {
      inputBytes += m.size;
      for (ObjFile *f : m.members)
        if (!f->size)
          warn(m.path + ": archive member '" + str(f->member) + "' is neither ET_REL nor LLVM bitcode");
        else
          members.push_back(addObj(f));
      if (!a.wholeArchive)
        shared = members;
    } else
      members = shared;
    for (u32 id : members)
      items.push_back({a.wholeArchive ? InputItem::Obj : InputItem::Lazy, id});
    return;
  }
  inputBytes += m.size;
  if (head.size() == 20 && head.starts_with(ELFMAG)) {
    u16 type = read<u16>(m.data + 16);
    if (type == ET_REL) {
      items.push_back({InputItem::Obj, addObj(newObj(m.data, m.size, path, {}))});
      return;
    }
    if (type == ET_DYN) {
      DsoFile *f = new (alloc<DsoFile>()) DsoFile{};
      f->data = m.data;
      f->size = m.size;
      f->path = path;
      f->soname = a.isLibrary ? path.substr(path.rfind('/') + 1) : path;
      f->asNeeded = a.asNeeded;
      f->id = dsos.size();
      items.push_back({InputItem::Dso, f->id});
      dsos.push_back(f);
      return;
    }
    fatal(m.path + ": unknown file type");
  }
  if (head.starts_with("BC\xC0\xDE"))
    unsupported(m.path + ": LLVM bitcode");
  readScript(a);
}

// Command line

static std::vector<string> tokenize(const string &s) {
  std::vector<string> v;
  string cur;
  bool in = false;
  char quote = 0;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    if (c == '\\' && i + 1 < s.size()) {
      cur += s[++i];
      in = true;
    } else if (quote) {
      if (c == quote)
        quote = 0;
      else
        cur += c;
    } else if (c == '\'' || c == '"') {
      quote = c;
      in = true;
    } else if (isspace((unsigned char)c)) {
      if (in)
        v.push_back(cur);
      cur.clear();
      in = false;
    } else {
      cur += c;
      in = true;
    }
  }
  if (in)
    v.push_back(cur);
  return v;
}

static void expand(const string &a, std::vector<string> &out) {
  if (a[0] != '@') {
    out.push_back(a);
    return;
  }
  Mapped m{a.substr(1)};
  mapFile(m);
  if (m.error)
    fatal("cannot open " + m.path + ": " + strerror(m.error));
  for (const string &t : tokenize(string((const char *)m.data, m.size)))
    expand(t, out);
}

void readFiles(int argc, char **argv) {
  std::vector<string> av;
  for (int i = 1; i < argc; ++i)
    if (argv[i][0])
      expand(argv[i], av);

  std::vector<Arg> args;
  bool asNeeded = false, wholeArchive = false, gnuHash = false, ehFrameHdr = false;
  int threads = 0;
  std::vector<std::pair<bool, bool>> states;
  size_t i = 0;
  string value;
  // Matches "--name value", "--name=value", and with one dash.
  auto valued = [&](string_view name) {
    string_view a = av[i];
    a.remove_prefix(a.starts_with("--") ? 2 : 1);
    if (!a.starts_with(name))
      return false;
    a.remove_prefix(name.size());
    if (a.empty()) {
      if (i + 1 == av.size())
        fatal(av[i] + ": missing argument");
      value = av[++i];
      return true;
    }
    if (a[0] != '=')
      return false;
    value = a.substr(1);
    return true;
  };
  auto flag = [&](string_view name) { return av[i] == "--" + str(name) || av[i] == "-" + str(name); };
  auto need = [&](std::initializer_list<string_view> ok, const char *option) {
    if (std::find(ok.begin(), ok.end(), value) == ok.end())
      unsupported("option " + string(option) + " " + value);
  };
  for (; i < av.size(); ++i) {
    const string &a = av[i];
    if (a[0] != '-') {
      args.push_back({a, false, asNeeded, wholeArchive, {}});
    } else if (a.starts_with("-L") || a.starts_with("-l")) {
      string v = a.substr(2);
      if (v.empty() && ++i < av.size())
        v = av[i];
      if (a[1] == 'L')
        opt.searchPaths.push_back(v);
      else
        args.push_back({v, true, asNeeded, wholeArchive, {}});
    } else if (flag("pie") || flag("pic-executable"))
      opt.pie = true;
    else if (flag("no-pie"))
      opt.pie = false;
    else if (flag("gc-sections"))
      opt.gcSections = true;
    else if (flag("no-gc-sections"))
      opt.gcSections = false;
    else if (flag("as-needed"))
      asNeeded = true;
    else if (flag("no-as-needed"))
      asNeeded = false;
    else if (flag("whole-archive"))
      wholeArchive = true;
    else if (flag("no-whole-archive"))
      wholeArchive = false;
    else if (flag("push-state"))
      states.push_back({asNeeded, wholeArchive});
    else if (flag("pop-state") && !states.empty()) {
      std::tie(asNeeded, wholeArchive) = states.back();
      states.pop_back();
    } else if (flag("start-group") || flag("end-group") || a == "-(" || a == "-)")
      continue;
    else if (flag("eh-frame-hdr"))
      ehFrameHdr = true;
    else if (flag("trace") || a == "-t")
      opt.trace = true;
    else if (flag("print-gc-sections"))
      opt.printGcSections = true;
    else if (flag("time-phases"))
      opt.time = true;
    else if (flag("tag-all-sections"))
      opt.tagAll = true;
    else if (flag("color-diagnostics"))
      colorDiagnostics = true;
    else if (valued("color-diagnostics")) {
      need({"always", "never", "auto"}, "--color-diagnostics");
      colorDiagnostics = value == "always" || (value == "auto" && isatty(2));
    } else if (a == "-z" && i + 1 < av.size()) {
      value = av[++i];
      if (value == "pack-relative-relocs")
        opt.relrPack = true;
      else
        need({"relro", "lazy", "noexecstack"}, "-z");
    } else if (valued("hash-style")) {
      need({"gnu"}, "--hash-style");
      gnuHash = true;
    } else if (valued("m"))
      need({"elf_x86_64"}, "-m");
    else if (valued("dynamic-linker"))
      opt.interp = value;
    else if (valued("dependency-file"))
      opt.dependencyFile = value;
    else if (valued("chroot"))
      opt.chroot = value;
    else if (valued("rpath"))
      opt.rpath += (opt.rpath.empty() ? "" : ":") + value;
    else if (valued("threads")) {
      threads = atoi(value.c_str());
      if (threads <= 0)
        fatal("--threads: expected a positive integer, but got '" + value + "'");
    } else if (valued("o"))
      opt.output = value;
    else if (valued("output"))
      opt.output = value;
    else
      unsupported("option " + a);
  }
  if (args.empty())
    fatal("no input files");
  if (!gnuHash || !ehFrameHdr)
    unsupported(string("linking without ") + (gnuHash ? "--eh-frame-hdr" : "--hash-style=gnu"));
  if (!threads)
    threads = std::min(16u, std::thread::hardware_concurrency());
  poolStart(std::min(threads, maxThreads));

  // An archive that is listed again shares its members.
  std::unordered_map<string, u32> firstUse;
  std::vector<u32> same(args.size());
  for (u32 i = 0; i < args.size(); ++i)
    same[i] = args[i].wholeArchive
                  ? i
                  : firstUse.try_emplace((args[i].isLibrary ? "-l" : "") + args[i].name, i).first->second;
  parallelFor(args.size(), [&](size_t i) {
    if (same[i] == i)
      openArg(args[i]);
  });
  for (u32 i = 0; i < args.size(); ++i)
    if (same[i] != i)
      args[i].file = args[same[i]].file;
  for (Arg &a : args)
    addFile(a);

  symBound = inputBytes / 12 + 65536 + idBatch * numThreads;
  symKeys = allocBound<SymKey>(symBound);
  symState = allocBound<u32>(symBound);
  symDef = allocBound<SymDef>(symBound);
  symFlags = allocBound<atomic<u16>>(symBound);
  symSec = allocBound<Sec *>(symBound);
  symVA = allocBound<u64>(symBound);
  u32 n = std::bit_ceil(u32(inputBytes / 1024 | 1023));
  buckets = allocBound<atomic<u32>>(n);
  bucketMask = n - 1;
}
