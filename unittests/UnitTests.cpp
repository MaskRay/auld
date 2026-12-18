//===- UnitTests.cpp - tests for pieces with no oracle-visible output -----===//

// One executable, no framework: a failed CHECK prints its location and the
// process exits non-zero.

#include "InputFiles.h"
#include "InputSection.h"
#include "Option.h"
#include "OutputSections.h"
#include "Support/Arena.h"
#include "Support/DJB.h"
#include "Support/Glob.h"
#include "Support/Hash.h"
#include "Support/Parallel.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include <cstddef>
#include <cstdio>
#include <set>
#include <string>

using namespace lld;

using namespace lld::elf;

static int failures;
#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
      ++failures;                                                              \
    }                                                                          \
  } while (0)

// Values from llvm/unittests/Support/xxhashTest.cpp (the XXH3 reference).
static void testXxh3() {
  constexpr size_t size = 2243;
  uint8_t a[size];
  uint64_t x = 1;
  for (size_t i = 0; i < size; ++i) {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    a[i] = uint8_t(x);
  }
  static const struct {
    size_t len;
    uint64_t expected;
  } cases[] = {
      {0, 0x2d06800538d394c2},    {1, 0xd0d496e05c553485},
      {2, 0x84d625edb7055eac},    {3, 0x6ea2d59aca5c3778},
      {4, 0xbf65290914e80242},    {5, 0xc01fd099ad4fc8e4},
      {6, 0x9e3ea8187399caa5},    {7, 0x9da8b60540644f5a},
      {8, 0xabc1413da6cd0209},    {9, 0x8bc89400bfed51f6},
      {16, 0x7e46916754d7c9b8},   {17, 0xed4be912ba5f836d},
      {32, 0xf59b59b58c304fd1},   {33, 0x9013fb74ca603e0c},
      {64, 0xfa5271fcce0db1c3},   {65, 0x79c42431727f1012},
      {96, 0x591ee0ddf9c9ccd1},   {97, 0x8ffc6a3111fe19da},
      {128, 0x06a146ee9a2da378},  {129, 0xbc7138129bf065da},
      {403, 0xcefeb3ffa532ad8c},  {512, 0xcdfa6b6268e3650f},
      {513, 0x4bb5d42742f9765f},  {2048, 0x330ce110cbb79eae},
      {2049, 0x3ba6afa0249fef9a}, {2240, 0xd61d4d2a94e926a8},
      {2243, 0x0979f786a24edde7},
  };
  for (auto &c : cases)
    CHECK(xxh3_64bits(a, c.len) == c.expected);
}

static void testStringRef() {
  unsigned long long v;
  CHECK(!getAsUnsignedInteger("0x1f", 0, v) && v == 31);
  CHECK(!getAsUnsignedInteger("017", 0, v) && v == 15);
  CHECK(!getAsUnsignedInteger("0b101", 0, v) && v == 5);
  CHECK(getAsUnsignedInteger("12x", 10, v));
  CHECK(getAsUnsignedInteger("", 10, v));
  CHECK(getAsUnsignedInteger("99999999999999999999999", 10, v));
  int i;
  CHECK(to_integer(StringRef("-12"), i) && i == -12);
  uint8_t b;
  CHECK(!to_integer(StringRef("256"), b));
  CHECK(StringRef("abc").edit_distance("abd") == 1);
  CHECK(StringRef("--versin").edit_distance("--version") == 1);
  CHECK(StringRef("kitten").edit_distance("sitting", true, 2) == 3);
  CHECK(utohexstr(255) == "FF" && utohexstr(255, true) == "ff");
  CHECK(utohexstr(0x1a, true, 8) == "0000001a");
  auto [l, r] = StringRef("a=b=c").split('=');
  CHECK(l == "a" && r == "b=c");
  CHECK(StringRef("  x ").trim() == "x");
  CHECK(StringRef("foo.o").ends_with(".o") && !StringRef("o").ends_with(".o"));
}

// Digests of the iteration orders llvm::DenseMap and DenseSet give after the
// same operations: growth at 3/4, erasure by backward shift, shrinking clear.
static void testDenseMap() {
  auto fold = [](auto &m) {
    uint64_t h = 0;
    for (auto &kv : m)
      h = h * 31 + kv.second;
    return h;
  };
  DenseMap<uint32_t, uint32_t> ints;
  DenseMap<StringRef, uint32_t> strs;
  DenseMap<std::pair<uint32_t, uint64_t>, uint32_t> pairs;
  DenseMap<const char *, uint32_t> ptrs;
  DenseSet<uint32_t> set;
  std::vector<std::string> names;
  for (uint32_t i = 0; i != 200; ++i)
    names.push_back("s" + std::to_string(i));
  for (uint32_t i = 0; i != 200; ++i) {
    if (i == 10)
      CHECK(fold(strs) == 0x4e161996979);
    if (i == 48)
      CHECK(fold(ints) == 0xbad6483f6787b54a);
    ints[i * 7] = i;
    strs[names[i]] = i;
    pairs[{i, uint64_t(i) << 32}] = i;
    ptrs[reinterpret_cast<const char *>(uintptr_t(i) << 4)] = i;
    set.insert(i * 7);
  }
  for (uint32_t i = 0; i < 200; i += 3) {
    ints.erase(i * 7);
    strs.erase(names[i]);
    pairs.erase({i, uint64_t(i) << 32});
    ptrs.erase(reinterpret_cast<const char *>(uintptr_t(i) << 4));
    set.erase(i * 7);
  }
  uint64_t h = 0;
  for (uint32_t k : set)
    h = h * 31 + k;
  CHECK(fold(ints) == 0x7fa38e64699ccabf);
  CHECK(fold(strs) == 0x55b217734199f701);
  CHECK(fold(pairs) == 0xb62a15cc2a99a923);
  CHECK(fold(ptrs) == 0x47cced17bfbae063);
  CHECK(h == 0x7d78e4bee3498b39);
  for (uint32_t i = 0; i != 200; ++i)
    if (i % 20)
      ints.erase(i * 7);
  ints.clear(); // 6 entries in 512 buckets: 64 buckets
  for (uint32_t i = 0; i != 40; ++i)
    ints[i * 7] = i;
  CHECK(fold(ints) == 0x2f4c0ab01da4e5ae);
}

// The simple case folding of every code point; the digest was taken from
// LLVM's generated UnicodeCaseFold.cpp (Unicode 18.0.0).
static void testFoldCharSimple() {
  uint64_t h = 0xcbf29ce484222325;
  unsigned changed = 0;
  for (int c = 0; c <= 0x10ffff; ++c) {
    int f = foldCharSimple(c);
    changed += f != c;
    h = (h ^ uint32_t(f)) * 0x100000001b3;
  }
  CHECK(changed == 1533 && h == 0x8e012488dea752c6);
}

static void testGlob() {
  auto match = [](StringRef pat, StringRef s) {
    Expected<GlobPattern> g = GlobPattern::create(pat);
    return g && g->match(s);
  };
  CHECK(match("*", ""));
  CHECK(match("a*c", "abbbc") && !match("a*c", "abbbd"));
  CHECK(match("lib*.a(*.o)", "libfoo.a(bar.o)"));
  CHECK(match("[a-c]x", "bx") && !match("[a-c]x", "dx"));
  CHECK(match("[^a-c]x", "dx") && !match("[!a-c]x", "bx"));
  CHECK(match("a\\*b", "a*b") && !match("a\\*b", "axb"));
  CHECK(match("?", "x") && !match("?", ""));
  CHECK(!GlobPattern::create("[a"));
  CHECK(!GlobPattern::create("a\\"));
  CHECK(hasWildcard("a*") && !hasWildcard("abc"));
}

static void testArena(Ctx &ctx) {
  // Bump allocation honors alignment and never hands out overlapping blocks,
  // also when many threads allocate from their own arenas.
  constexpr size_t n = 20000;
  std::vector<std::pair<uintptr_t, size_t>> blocks(n);
  parallelFor(ctx, 0, n, [&](size_t i) {
    size_t size = 1 + i % 97;
    size_t align = size_t(1) << (i % 7);
    void *p = arena().alloc(size, align);
    memset(p, int(i), size);
    blocks[i] = {reinterpret_cast<uintptr_t>(p), size};
    if (reinterpret_cast<uintptr_t>(p) % align)
      __atomic_add_fetch(&failures, 1, __ATOMIC_RELAXED);
  });
  std::sort(blocks.begin(), blocks.end());
  for (size_t i = 1; i < n; ++i)
    CHECK(blocks[i - 1].first + blocks[i - 1].second <= blocks[i].first);
  // A block larger than a chunk gets its own mapping.
  char *big = static_cast<char *>(arena().alloc(size_t(80) << 20, 64));
  big[0] = big[(size_t(80) << 20) - 1] = 1;
  CHECK(reinterpret_cast<uintptr_t>(big) % 64 == 0);
  StringSaver saver;
  StringRef s = saver.save(StringRef("hello", 5));
  CHECK(s == "hello" && s.data()[5] == 0);
}

static void testParallelFor(Ctx &ctx) {
  // Every index is visited exactly once, whatever the grain; nested loops run.
  for (size_t grain : {size_t(1), size_t(7), size_t(1000)}) {
    constexpr size_t n = 100003;
    std::vector<uint8_t> seen(n);
    parallelFor(ctx, 0, n, [&](size_t i) { ++seen[i]; }, grain);
    size_t bad = 0;
    for (uint8_t c : seen)
      bad += c != 1;
    CHECK(bad == 0);
  }
  std::vector<uint64_t> sums(64);
  parallelFor(ctx, 0, sums.size(), [&](size_t i) {
    uint64_t local[100] = {};
    parallelFor(ctx, 0, 100, [&](size_t j) { local[j] = i * j; });
    for (uint64_t v : local)
      sums[i] += v;
  });
  for (size_t i = 0; i != sums.size(); ++i)
    CHECK(sums[i] == i * 4950);
  parallelFor(ctx, 5, 5, [&](size_t) { ++failures; });
}

static void testSymbolTable() {
  Ctx &ctx = *new Ctx;
  ctx.pool.init(8);
  setErrorHandler(&ctx.e);
  ctx.arg.versionDefinitions.resize(2);
  SymbolTable symtab(ctx);
  constexpr size_t distinct = 50000, refs = 400000;
  std::vector<std::string> names(distinct);
  for (size_t i = 0; i != distinct; ++i)
    names[i] = "_ZN4name" + std::to_string(i * 2654435761u) + "E";
  symtab.init(distinct);

  // Threads interning the same names in the same order race on each name, and
  // all get the same symbol.
  std::vector<Symbol *> got(refs);
  parallelFor(ctx, 0, refs / distinct, [&](size_t t) {
    for (size_t k = 0; k != distinct; ++k)
      got[t * distinct + k] = symtab.intern(names[k], xxh3_64bits(names[k]));
  });
  std::vector<Symbol *> byName(distinct);
  size_t mismatches = 0;
  for (size_t i = 0; i != refs; ++i) {
    size_t k = i % distinct;
    if (!got[i] || got[i]->getName() != StringRef(names[k]))
      ++mismatches;
    else if (!byName[k])
      byName[k] = got[i];
    else if (byName[k] != got[i])
      ++mismatches;
  }
  CHECK(mismatches == 0);
  std::set<Symbol *> all(byName.begin(), byName.end());
  CHECK(all.size() == distinct);
  // The loser of a race keeps its slot for its next name: each block of 4096
  // holds one run of symbols.
  size_t runs = 0;
  for (auto it = all.begin(); it != all.end(); ++it)
    runs += it == all.begin() || *std::prev(it) + 1 != *it;
  CHECK(runs <= distinct / 4096 + 1 + ctx.pool.threadCount());
  for (Symbol *s : byName) {
    CHECK(s->isPlaceholder() && s->versionId == llvm::ELF::VER_NDX_GLOBAL &&
          !s->inserted && !s->comdatTaken);
  }

  // Interned names are not part of the link until inserted; insertion order
  // is getSymbols() order.
  CHECK(symtab.find(names[0]) == nullptr);
  CHECK(symtab.insert(StringRef(names[5])) == byName[5]);
  CHECK(symtab.insert(StringRef(names[3])) == byName[3]);
  CHECK(symtab.insert(byName[5]) == byName[5]);
  CHECK(symtab.find(names[5]) == byName[5]);
  CHECK(symtab.getSymbols().size() == 2 && symtab.getSymbols()[0] == byName[5]);

  // foo@@v1 is keyed by "foo"; foo@v1 by the whole name. Until its version is
  // parsed a symbol has the name lld gives it.
  Symbol *foo = symtab.insert(StringRef("foo"));
  Symbol *def = symtab.insert(StringRef("foo@@v1"));
  Symbol *nondef = symtab.insert(StringRef("foo@v1"));
  CHECK(foo == def && foo != nondef);
  CHECK(foo->getName() == "foo@@v1" && foo->hasVersionSuffix &&
        *foo->getVersionSuffix() == 0);
  CHECK(nondef->getName() == "foo@v1" && nondef->hasVersionSuffix);
  CHECK(symtab.find("foo") == foo && symtab.find("foo@v1") == nondef);
  CHECK(symtab.find("foo@@v1") == nullptr);
  foo->parseSymbolVersion(ctx);
  nondef->parseSymbolVersion(ctx);
  CHECK(foo->getName() == "foo" &&
        StringRef(foo->getVersionSuffix()) == "@@v1");
  CHECK(nondef->getName() == "foo" &&
        StringRef(nondef->getVersionSuffix()) == "@v1");
  CHECK(symtab.find("foo") == foo && symtab.find("foo@v1") == nondef &&
        symtab.insert(StringRef("foo@v1")) == nondef &&
        symtab.insert(StringRef("foo")) == foo);

  // insert("bar@@v1") by the resolving thread while other threads intern
  // "bar": one symbol.
  {
    std::vector<Symbol *> res(20000);
    std::atomic<Symbol *> inserted{nullptr};
    parallelFor(ctx, 0, res.size(), [&](size_t i) {
      if (i == 5000 && threadIndex == 0)
        inserted = symtab.insert(StringRef("bar@@v1"));
      res[i] = symtab.intern("bar", xxh3_64bits(StringRef("bar")));
    });
    Symbol *bar = symtab.insert(StringRef("bar@@v1"));
    CHECK(std::set<Symbol *>(res.begin(), res.end()).size() == 1 &&
          res[0] == bar && (!inserted || inserted == bar) &&
          bar->getName() == "bar@@v1" && symtab.find("bar") == bar);
  }

  // A COMDAT signature shares the symbol of its name.
  Symbol *sig = symtab.intern("sig", xxh3_64bits(StringRef("sig")));
  CHECK(!sig->comdatTaken && symtab.find("sig") == nullptr &&
        symtab.insert(StringRef("sig")) == sig);

  // The table never rehashes: a table sized far too small only has long
  // chains, and a symbol copied for --wrap stays in its chain.
  {
    SymbolTable small(ctx);
    small.init(1);
    std::vector<Symbol *> res(distinct);
    parallelFor(ctx, 0, distinct, [&](size_t i) {
      res[i] = small.intern(names[i], xxh3_64bits(names[i]));
    });
    CHECK(small.find("not there") == nullptr);
    for (size_t i = 0; i != distinct; ++i)
      CHECK(small.insert(StringRef(names[i])) == res[i]);
    CHECK(std::set<Symbol *>(res.begin(), res.end()).size() == distinct);
    CHECK(small.getSymbols().size() == distinct);

    Symbol *sym = res[10], *real = res[20], *wrap = res[30];
    small.wrap(sym, real, wrap);
    CHECK(small.find(names[20]) == sym && small.find(names[10]) == wrap &&
          real->getName() == StringRef(names[10]) && real->inserted);
    size_t found = 0;
    for (size_t i = 0; i != distinct; ++i)
      found += small.find(names[i]) != nullptr;
    CHECK(found == distinct);
  }
}

static void testSymbolLayout() {
  CHECK(sizeof(Symbol) == 64 && alignof(Symbol) == 64);
  CHECK(offsetof(Symbol, nameData) == 0 && offsetof(Symbol, file) == 8 &&
        offsetof(Symbol, value) == 16 && offsetof(Symbol, size) == 24 &&
        offsetof(Symbol, section) == 32 && offsetof(Symbol, nameSize) == 40 &&
        offsetof(Symbol, next) == 44 && offsetof(Symbol, auxIdx) == 48 &&
        offsetof(Symbol, hashTag) == 52 && offsetof(Symbol, versionId) == 54 &&
        offsetof(Symbol, flags) == 58 && offsetof(Symbol, stOther) == 61 &&
        offsetof(Symbol, symbolKind) == 62);

  // The kinds of one struct, through lld's resolve and overwrite.
  Ctx &ctx = *new Ctx;
  InputFile *file = createInternalFile(ctx, "<internal>");
  Symbol *sym = makeSymbol("x");
  sym->resolve(ctx, Undefined{file, llvm::ELF::STB_WEAK, llvm::ELF::STV_HIDDEN,
                              llvm::ELF::STT_FUNC});
  CHECK(sym->isUndefined() && sym->isWeak() && sym->discardedSecIdx == 0 &&
        sym->getSection() == nullptr);
  auto *sec = make<InputSection>(nullptr, ".x", 0, 0, 1, 0, 0);
  sym->resolve(ctx, Defined{file, llvm::ELF::STB_GLOBAL, llvm::ELF::STV_DEFAULT,
                            llvm::ELF::STT_OBJECT, 8, 4, sec});
  CHECK(sym->isDefined() && sym->isGlobal() && sym->value == 8 &&
        sym->size == 4 && sym->getSection() == sec &&
        sym->visibility() == llvm::ELF::STV_HIDDEN && sym->isObject());
  // A second global definition does not replace the first.
  sym->resolve(ctx, Defined{file, llvm::ELF::STB_GLOBAL, llvm::ELF::STV_DEFAULT,
                            llvm::ELF::STT_FUNC, 16, 4, nullptr});
  CHECK(sym->value == 8 && sym->section == sec);
  Symbol *d = makeDefined(file, "y", llvm::ELF::STB_LOCAL, 0,
                          llvm::ELF::STT_NOTYPE, 1, 2, nullptr);
  CHECK(d->isDefined() && d->isLocal() && d->getName() == "y" && !d->inserted);
}

static void testSections() {
  CHECK(sizeof(InputSection) == 64 && alignof(InputSection) == 64);
  CHECK(offsetof(InputSection, file) == 0 &&
        offsetof(InputSection, nameData) == 8 &&
        offsetof(InputSection, parent) == 16 &&
        offsetof(InputSection, size) == 24 &&
        offsetof(InputSection, outSecOff) == 32 &&
        offsetof(InputSection, flags) == 40 &&
        offsetof(InputSection, type) == 44 &&
        offsetof(InputSection, shndx) == 48 &&
        offsetof(InputSection, relSecIdx) == 52 &&
        offsetof(InputSection, entsize) == 56 &&
        offsetof(InputSection, kind) == 60 &&
        offsetof(InputSection, p2align) == 61 &&
        offsetof(InputSection, live) == 62);
  // The subclasses only add data.
  CHECK(sizeof(MergeInputSection) == 128 && sizeof(EhInputSection) == 128);

  // A section without a header: no contents, link or info, no side data.
  Ctx &ctx = *new Ctx;
  auto *sec = make<InputSection>(nullptr, ".x", llvm::ELF::SHT_PROGBITS,
                                 llvm::ELF::SHF_ALLOC, 16, 0, 0);
  CHECK(sec->name() == ".x" && sec->addralign() == 16 && sec->isLive() &&
        sec->isDirect() && sec->content().empty() && sec->link() == 0 &&
        sec->getFlagsAbove31() == 0 && !sec->nextInSectionGroup() &&
        sec->dependentSections().empty());

  // Anchors: the start stays at 0, the end follows the size.
  OutputSection os(ctx, ".text", llvm::ELF::SHT_PROGBITS, llvm::ELF::SHF_ALLOC);
  InputSection *start = os.anchor(false), *end = os.anchor(true);
  CHECK(start != end && start->kind == InputSection::Anchor &&
        end->kind == InputSection::Anchor && start->parent == &os &&
        end->parent == &os && start->size == 0 && !start->isDirect());
  os.setSize(0x40);
  CHECK(os.size() == 0x40 && start->outSecOff == 0 && end->outSecOff == 0x40);

  // The vptr of a synthetic section precedes its InputSection.
  auto *bss = make<BssSection>(ctx, "COMMON", 24, 8);
  InputSection *base = bss;
  CHECK(base->kind == InputSection::Synthetic && base->bss &&
        base->size == 24 && asSynthetic(base) == bss &&
        asSynthetic(base)->isNeeded() && base->isDirect());
}

// Each expectation below is what `ld.lld` prints or accepts for the same
// arguments.
static void testOptions() {
  using namespace lld::elf::opt;
  OptTable table;
  auto parse = [&](std::vector<const char *> v, unsigned &mi, unsigned &mc) {
    return table.parseArgs(v, mi, mc);
  };
  unsigned mi, mc;
  {
    // Joined, separate, joined-or-separate and '=' forms.
    InputArgList args = parse({"-o", "out", "-ofoo", "--output=bar", "-L", "d1",
                               "-Ld2", "--library-path=d3", "a.o", "-"},
                              mi, mc);
    CHECK(mc == 0);
    CHECK(args.getLastArgValue(OPT_o) == "bar");
    CHECK(args.filtered(OPT_o).size() == 3);
    auto libs = args.filtered(OPT_library_path);
    CHECK(libs.size() == 3 && StringRef(libs[1]->getValue()) == "d2");
    auto inputs = args.filtered(OPT_INPUT);
    CHECK(inputs.size() == 2 && StringRef(inputs[1]->getValue()) == "-");
  }
  {
    // Aliases resolve to the aliased option, with alias arguments.
    InputArgList args =
        parse({"--build-id", "-E", "-(", "--no-color-diagnostics"}, mi, mc);
    opt::Arg *b = args.getLastArg(OPT_build_id);
    CHECK(b && StringRef(b->getValue()) == "sha1");
    CHECK(b && b->getAsString(args) == "--build-id");
    CHECK(args.hasArg(OPT_export_dynamic) && args.hasArg(OPT_start_group));
    CHECK(StringRef(args.getLastArg(OPT_color_diagnostics)->getValue()) ==
          "never");
  }
  {
    // Last one wins; hasFlag.
    InputArgList args =
        parse({"--gc-sections", "--no-gc-sections", "-pie"}, mi, mc);
    CHECK(!args.hasFlag(OPT_gc_sections, OPT_no_gc_sections, true));
    CHECK(args.hasFlag(OPT_pie, OPT_no_pie, false));
  }
  {
    // A missing argument reports the index of the option.
    InputArgList args = parse({"a.o", "-o"}, mi, mc);
    CHECK(mc == 1 && mi == 1);
  }
  {
    // Unknown options, with and without a near miss. --threads= has only the
    // "--" prefix, so "-threads" is unknown and "4" is an input.
    InputArgList args = parse({"--versin", "--no-such-option-at-all", "-zfoo",
                               "--threads=3", "-threads", "4"},
                              mi, mc);
    auto unknown = args.filtered(OPT_UNKNOWN);
    CHECK(unknown.size() == 3);
    std::string nearest;
    CHECK(table.findNearest("--versin", nearest) == 1 &&
          nearest == "--version");
    CHECK(table.findNearest("--no-such-option-at-all", nearest) > 1);
    CHECK(table.findNearest("-threads", nearest) == 1 &&
          nearest == "--threads");
    CHECK(table.findNearest("-threads=4", nearest) == 1 &&
          nearest == "--threads=4");
    CHECK(StringRef(args.getLastArg(OPT_z)->getValue()) == "foo");
    CHECK(args.getLastArgValue(OPT_threads) == "3");
    CHECK(args.filtered(OPT_INPUT).size() == 1);
  }
  {
    // Single-dash long options; -l and -y take joined or separate values.
    InputArgList args = parse({"-shared", "-lfoo", "-l", "bar", "-ymalloc",
                               "-soname=x", "-soname", "y", "-hz"},
                              mi, mc);
    CHECK(args.hasArg(OPT_shared));
    CHECK(args.filtered(OPT_library).size() == 2);
    CHECK(args.getLastArgValue(OPT_trace_symbol) == "malloc");
    CHECK(args.getLastArgValue(OPT_soname) == "z");
  }
  {
    std::vector<const char *> v;
    tokenizeGNUCommandLine("a 'b c' \"d\\\"e\" f\\ g\n\th", v);
    CHECK(v.size() == 5 && StringRef(v[1]) == "b c" &&
          StringRef(v[2]) == "d\"e" && StringRef(v[3]) == "f g" &&
          StringRef(v[4]) == "h");
    v.clear();
    tokenizeWindowsCommandLine("a \"b c\" d\\e \"f\\\"g\"", v);
    CHECK(v.size() == 4 && StringRef(v[1]) == "b c" &&
          StringRef(v[2]) == "d\\e" && StringRef(v[3]) == "f\"g");
  }
  std::string help = table.getHelp("ld.lld [options] file...", "lld");
  CHECK(StringRef(help).starts_with(
      "OVERVIEW: lld\n\nUSAGE: ld.lld [options] file...\n\nOPTIONS:\n"));
  CHECK(StringRef(help).contains("  --version-script=<value>\n"));
}

int main() {
  Ctx &ctx = *new Ctx;
  ctx.pool.init(8);
  testXxh3();
  testStringRef();
  testDenseMap();
  testGlob();
  testFoldCharSimple();
  testArena(ctx);
  testParallelFor(ctx);
  testSymbolLayout();
  testSections();
  testSections();
  testSymbolTable();
  testOptions();
  if (failures) {
    fprintf(stderr, "%d check(s) failed\n", failures);
    return 1;
  }
  printf("all unit tests passed\n");
  return 0;
}
