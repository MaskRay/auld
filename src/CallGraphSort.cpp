//===- CallGraphSort.cpp - port of lld/ELF/CallGraphSort.cpp --------------===//

// Sorts sections by the call graph profile (hfsort; cdsort is in
// CodeLayout.cpp), and reads the profile (lld's Driver.cpp).

#include "CallGraphSort.h"
#include "Crel.h"
#include "Driver.h"
#include "OutputSections.h"
#include "SectionOrder.h"
#include "Support/CodeLayout.h"
#include "Support/Parallel.h"
#include "Symbols.h"
#include <numeric>

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// lld's MapVector ctx.arg.callGraphProfile while it is read.
struct CallGraphProfile {
  using SectionPair = std::pair<const InputSection *, const InputSection *>;
  IndexedSet<SectionPair, BytesHash> edges;
  SmallVector<uint64_t, 0> weights;
  void add(const InputSection *from, const InputSection *to, uint64_t weight) {
    auto [idx, inserted] = edges.insert({from, to});
    if (inserted)
      weights.push_back(weight);
    else
      weights[idx] += weight;
  }
  void save(Ctx &ctx) {
    ctx.arg.callGraphProfile.reserve(weights.size());
    for (size_t i = 0, e = weights.size(); i != e; ++i)
      ctx.arg.callGraphProfile.push_back({edges.keys[i], weights[i]});
  }
};
} // namespace

// lld's dyn_cast_or_null<InputSectionBase>(sym->section) of a Defined.
static InputSection *getDefinedSection(const Symbol &sym) {
  if (sym.isDefined() && sym.section &&
      sym.section->kind != InputSection::Anchor)
    return sym.section;
  return nullptr;
}

void elf::readCallGraph(Ctx &ctx, MemoryBufferRef mb) {
  // A line is "from to count"; the names are indices into `table`.
  struct Line {
    uint32_t from;
    uint32_t to;
    uint64_t count;
  };
  SmallVector<Line, 0> lines;
  bool parseError = false;
  NameTable table;
  forEachLine(mb, [&](StringRef line) {
    // As line.split(fields, ' '): exactly three fields, which may be empty.
    size_t p1 = line.find(' ');
    size_t p2 = p1 == StringRef::npos ? p1 : line.find(' ', p1 + 1);
    uint64_t count;
    if (p2 == StringRef::npos || line.find(' ', p2 + 1) != StringRef::npos ||
        !to_integer(line.substr(p2 + 1), count)) {
      parseError = true;
      return false;
    }
    lines.push_back({table.insert(line.substr(0, p1)).first,
                     table.insert(line.substr(p1 + 1, p2 - p1 - 1)).first,
                     count});
    return true;
  });

  // lld maps every symbol name of every file to its symbol, so the last one
  // in file and symbol table order wins: 1 + (file << 32 | symbol index).
  std::unique_ptr<std::atomic<uint64_t>[]> last(
      new std::atomic<uint64_t>[table.keys.size()]());
  parallelFor(ctx, 0, ctx.objectFiles.size(), [&](size_t fileIdx) {
    const ObjFile &f = *ctx.objectFiles[fileIdx];
    ArrayRef<Elf_Sym> eSyms = f.getELFSyms();
    const uint32_t firstGlobal = f.getFirstGlobal();
    ArrayRef<Symbol *> globals = f.getGlobalSymbols();
    for (uint32_t i = 0, e = eSyms.size(); i != e; ++i) {
      uint32_t idx =
          table.find(i < firstGlobal ? f.getLocalName(eSyms[i])
                                     : globals[i - firstGlobal]->getName());
      if (!idx)
        continue;
      uint64_t v = (uint64_t(fileIdx) << 32 | i) + 1;
      std::atomic<uint64_t> &a = last[idx - 1];
      for (uint64_t cur = a.load(std::memory_order_relaxed);
           cur < v &&
           !a.compare_exchange_weak(cur, v, std::memory_order_relaxed);)
        ;
    }
  });

  // lld's findSection: the section of the symbol, after its warnings.
  auto findSection = [&](uint32_t idx) -> InputSection * {
    StringRef name = table.keys[idx];
    uint64_t v = last[idx].load(std::memory_order_relaxed);
    if (!v) {
      if (ctx.arg.warnSymbolOrdering)
        Warn(ctx) << mb.getBufferIdentifier() << ": no such symbol: " << name;
      return nullptr;
    }
    const ObjFile &f = *ctx.objectFiles[(v - 1) >> 32];
    uint32_t symIdx = uint32_t(v - 1);
    if (symIdx < f.getFirstGlobal()) {
      LocalSym s = classifyLocal(f, symIdx);
      warnUnorderableLocal(ctx, f, symIdx, s.kind);
      return s.sec;
    }
    Symbol *sym = f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    maybeWarnUnorderableSymbol(ctx, sym);
    return getDefinedSection(*sym);
  };
  // A name that resolves without a warning is resolved once.
  struct Resolved {
    InputSection *sec = nullptr;
    bool quiet = false;
  };
  std::unique_ptr<Resolved[]> resolved(new Resolved[table.keys.size()]);
  auto resolve = [&](uint32_t idx) {
    Resolved &r = resolved[idx];
    if (!r.quiet) {
      r.sec = findSection(idx);
      r.quiet = !ctx.arg.warnSymbolOrdering || (r.sec && r.sec->isLive());
    }
    return r.sec;
  };

  CallGraphProfile profile;
  for (const Line &line : lines)
    if (InputSection *from = resolve(line.from))
      if (InputSection *to = resolve(line.to))
        profile.add(from, to, line.count);
  profile.save(ctx);
  if (parseError)
    ErrAlways(ctx) << mb.getBufferIdentifier() << ": parse error";
}

// getSectionContentsAsArray whose error is lld's check() or CHECK(): after
// `prefix`, without the file name.
template <class T>
static ArrayRef<T> getContents(Ctx &ctx, ObjFile &f, const Elf_Shdr &sec,
                               StringRef prefix = "") {
  ArrayRef<T> ret;
  DeferredDiags d;
  runDeferred(d, 0, [&] { ret = f.getSectionContentsAsArray<T>(sec); });
  if (!d.empty())
    Fatal(ctx) << prefix
               << StringRef(d.diags[0].msg).substr(toStr(ctx, &f).size() + 2);
  return ret;
}

// If SHT_LLVM_CALL_GRAPH_PROFILE and its relocation section exist, returns
// true and populates cgProfile and symbolIndices.
static bool
processCallGraphRelocations(Ctx &ctx, SmallVector<uint32_t, 32> &symbolIndices,
                            ArrayRef<Elf_CGProfile> &cgProfile,
                            ObjFile *inputObj) {
  if (inputObj->cgProfileSectionIndex == SHN_UNDEF)
    return false;

  ArrayRef<Elf_Shdr> objSections = inputObj->getELFShdrs();
  symbolIndices.clear();
  cgProfile = getContents<Elf_CGProfile>(
      ctx, *inputObj, objSections[inputObj->cgProfileSectionIndex]);

  for (size_t i = 0, e = objSections.size(); i < e; ++i) {
    const Elf_Shdr &sec = objSections[i];
    if (sec.sh_info == inputObj->cgProfileSectionIndex) {
      if (sec.sh_type == SHT_CREL) {
        const StringRef prefix = "could not retrieve cg profile rela section: ";
        ArrayRef<uint8_t> content =
            getContents<uint8_t>(ctx, *inputObj, sec, prefix);
        size_t pos = 0;
        const char *err = decodeCrel(
            content, [](uint64_t, bool) {},
            [&](elf::Elf_Crel r) { symbolIndices.push_back(r.r_symidx); },
            &pos);
        // The messages of llvm's DataExtractor.
        char msg[128];
        if (err && !strcmp(err, "unexpected end of data"))
          snprintf(msg, sizeof msg,
                   "unexpected end of data at offset 0x%zx while reading "
                   "[0x%zx, 0x%zx)",
                   pos, pos, pos + 1);
        else if (err)
          snprintf(msg, sizeof msg,
                   "unable to decode LEB128 at offset 0x%8.8zx: %s", pos, err);
        if (err)
          Fatal(ctx) << prefix << msg;
        break;
      }
      if (sec.sh_type == SHT_RELA) {
        for (const Elf_Rela &rel : getContents<Elf_Rela>(
                 ctx, *inputObj, sec,
                 "could not retrieve cg profile rela section: "))
          symbolIndices.push_back(rel.getSymbol());
        break;
      }
      if (sec.sh_type == SHT_REL) {
        for (const Elf_Rel &rel : getContents<Elf_Rel>(
                 ctx, *inputObj, sec,
                 "could not retrieve cg profile rel section: "))
          symbolIndices.push_back(rel.getSymbol());
        break;
      }
    }
  }
  if (symbolIndices.empty())
    Warn(ctx)
        << "SHT_LLVM_CALL_GRAPH_PROFILE exists, but relocation section doesn't";
  return !symbolIndices.empty();
}

void elf::readCallGraphsFromObjectFiles(Ctx &ctx) {
  SmallVector<uint32_t, 32> symbolIndices;
  ArrayRef<Elf_CGProfile> cgProfile;
  // The section of a Defined, a dead section included.
  auto getSection = [](SymbolRef ref) -> InputSection * {
    if (ref.isLocal())
      return classifyLocal(*ref.file, ref.index).sec;
    return getDefinedSection(ref.global());
  };
  CallGraphProfile profile;
  for (ObjFile *obj : ctx.objectFiles) {
    if (!processCallGraphRelocations(ctx, symbolIndices, cgProfile, obj))
      continue;

    if (symbolIndices.size() != cgProfile.size() * 2)
      Fatal(ctx) << "number of relocations doesn't match Weights";

    for (uint32_t i = 0, size = cgProfile.size(); i < size; ++i) {
      const Elf_CGProfile &cgpe = cgProfile[i];
      SymbolRef fromSym = obj->getSymbol(symbolIndices[i * 2]);
      SymbolRef toSym = obj->getSymbol(symbolIndices[i * 2 + 1]);
      InputSection *from = getSection(fromSym);
      InputSection *to = getSection(toSym);
      if (from && to)
        profile.add(from, to, cgpe.cgp_weight);
    }
  }
  profile.save(ctx);
}

namespace {
struct Edge {
  int from;
  uint64_t weight;
};

struct Cluster {
  Cluster(int sec, size_t s) : next(sec), prev(sec), size(s) {}

  double getDensity() const {
    if (size == 0)
      return 0;
    return double(weight) / double(size);
  }

  int next;
  int prev;
  uint64_t size;
  uint64_t weight = 0;
  uint64_t initialWeight = 0;
  Edge bestPred = {-1, 0};
};

/// Call-Chain Clustering (C^3): each section starts as a cluster and joins its
/// most likely predecessor; the clusters are then sorted by weight / size.
class CallGraphSort {
public:
  CallGraphSort(Ctx &);

  SectionPriorities run();

private:
  Ctx &ctx;
  std::vector<Cluster> clusters;
  std::vector<const InputSection *> sections;
};

// Maximum amount the combined cluster density can be worse than the original
// cluster to consider merging.
constexpr int MAX_DENSITY_DEGRADATION = 8;

// Maximum cluster size in bytes.
constexpr uint64_t MAX_CLUSTER_SIZE = 1024 * 1024;
} // end anonymous namespace

// Generates a graph between InputSections with the weights of
// ctx.arg.callGraphProfile.
CallGraphSort::CallGraphSort(Ctx &ctx) : ctx(ctx) {
  auto &profile = ctx.arg.callGraphProfile;
  IndexedSet<const InputSection *, BytesHash> secToCluster;

  auto getOrCreateNode = [&](const InputSection *isec) -> int {
    auto res = secToCluster.insert(isec);
    if (res.second) {
      sections.push_back(isec);
      clusters.emplace_back(clusters.size(), isec->size);
    }
    return res.first;
  };

  // Create the graph.
  for (auto &c : profile) {
    const InputSection *fromSB = c.first.first;
    const InputSection *toSB = c.first.second;
    uint64_t weight = c.second;

    // Ignore edges between input sections of different output sections: they
    // can't be placed adjacently, which messes with cluster size and density.
    if (getOutputSection(ctx, fromSB) != getOutputSection(ctx, toSB))
      continue;

    int from = getOrCreateNode(fromSB);
    int to = getOrCreateNode(toSB);

    clusters[to].weight += weight;

    if (from == to)
      continue;

    // Remember the best edge.
    Cluster &toC = clusters[to];
    if (toC.bestPred.from == -1 || toC.bestPred.weight < weight) {
      toC.bestPred.from = from;
      toC.bestPred.weight = weight;
    }
  }
  for (Cluster &c : clusters)
    c.initialWeight = c.weight;
}

// It's bad to merge clusters which would degrade the density too much.
static bool isNewDensityBad(Cluster &a, Cluster &b) {
  double newDensity = double(a.weight + b.weight) / double(a.size + b.size);
  return newDensity < a.getDensity() / MAX_DENSITY_DEGRADATION;
}

// Find the leader of V's cluster: union-find with path halving.
static int getLeader(int *leaders, int v) {
  while (leaders[v] != v) {
    leaders[v] = leaders[leaders[v]];
    v = leaders[v];
  }
  return v;
}

static void mergeClusters(std::vector<Cluster> &cs, Cluster &into, int intoIdx,
                          Cluster &from, int fromIdx) {
  int tail1 = into.prev, tail2 = from.prev;
  into.prev = tail2;
  cs[tail2].next = intoIdx;
  from.prev = tail1;
  cs[tail1].next = fromIdx;
  into.size += from.size;
  into.weight += from.weight;
  from.size = 0;
  from.weight = 0;
}

// Group InputSections into clusters using the Call-Chain Clustering heuristic
// then sort the clusters by density.
SectionPriorities CallGraphSort::run() {
  std::vector<int> sorted(clusters.size());
  std::unique_ptr<int[]> leaders(new int[clusters.size()]);

  std::iota(leaders.get(), leaders.get() + clusters.size(), 0);
  std::iota(sorted.begin(), sorted.end(), 0);
  elf::stable_sort(sorted, [&](int a, int b) {
    return clusters[a].getDensity() > clusters[b].getDensity();
  });

  for (int l : sorted) {
    // The cluster index is the same as the index of its leader here because
    // clusters[L] has not been merged into another cluster yet.
    Cluster &c = clusters[l];

    // Don't consider merging if the edge is unlikely.
    if (c.bestPred.from == -1 || c.bestPred.weight * 10 <= c.initialWeight)
      continue;

    int predL = getLeader(leaders.get(), c.bestPred.from);
    if (l == predL)
      continue;

    Cluster *predC = &clusters[predL];
    if (c.size + predC->size > MAX_CLUSTER_SIZE)
      continue;

    if (isNewDensityBad(*predC, c))
      continue;

    leaders[l] = predL;
    mergeClusters(clusters, *predC, predL, c, l);
  }

  // Sort remaining non-empty clusters by density.
  sorted.clear();
  for (int i = 0, e = (int)clusters.size(); i != e; ++i)
    if (clusters[i].size > 0)
      sorted.push_back(i);
  elf::stable_sort(sorted, [&](int a, int b) {
    return clusters[a].getDensity() > clusters[b].getDensity();
  });

  SectionPriorities orderMap;
  int curOrder = -clusters.size();
  for (int leader : sorted) {
    for (int i = leader;;) {
      orderMap.push_back({sections[i], curOrder++});
      i = clusters[i].next;
      if (i == leader)
        break;
    }
  }
  if (!ctx.arg.printSymbolOrder.empty()) {
    int fd = ctx.openAuxiliaryFile(ctx.arg.printSymbolOrder);
    if (fd < 0) {
      ErrAlways(ctx) << "cannot open " << ctx.arg.printSymbolOrder << ": "
                     << errnoMessage(errno);
      return orderMap;
    }

    // Print the symbols ordered by C3, in the order of increasing curOrder
    // Instead of sorting all the orderMap, just repeat the loops above.
    std::string os;
    for (int leader : sorted)
      for (int i = leader;;) {
        // Search the section's file for the Defined symbols within the section.
        // The writer has made the symbols of dead sections Undefined.
        if (auto *f = dyn_cast<ObjFile>(sections[i]->file)) {
          ArrayRef<Elf_Sym> eSyms = f->getELFSyms();
          const uint32_t firstGlobal = f->getFirstGlobal();
          for (uint32_t j = 0, e = eSyms.size(); j != e; ++j) {
            if (j < firstGlobal) {
              // Filter out section-type symbols here.
              if (eSyms[j].getType() == STT_SECTION)
                continue;
              LocalSym s = classifyLocal(*f, j);
              if (s.kind == LocalSym::Defined && s.sec == sections[i])
                (os += f->getLocalName(eSyms[j])) += '\n';
              continue;
            }
            Symbol *sym = f->getGlobalSymbols()[j - firstGlobal];
            if (!sym->isSection() && getDefinedSection(*sym) == sections[i])
              (os += sym->getName()) += '\n';
          }
        }
        i = clusters[i].next;
        if (i == leader)
          break;
      }
    ctx.writeAuxiliaryFile(fd, os);
  }

  return orderMap;
}

// Sort sections by the profile data using the Cache-Directed Sort algorithm,
// which co-locates frequently executed code sections.
static SectionPriorities computeCacheDirectedSortOrder(Ctx &ctx) {
  SmallVector<uint64_t, 0> funcSizes;
  SmallVector<uint64_t, 0> funcCounts;
  SmallVector<codelayout::EdgeCount, 0> callCounts;
  SmallVector<uint64_t, 0> callOffsets;
  SmallVector<const InputSection *, 0> sections;
  IndexedSet<const InputSection *, BytesHash> secToTargetId;

  auto getOrCreateNode = [&](const InputSection *inSec) -> size_t {
    auto res = secToTargetId.insert(inSec);
    if (res.second) {
      // inSec does not appear before in the graph.
      sections.push_back(inSec);
      funcSizes.push_back(inSec->size);
      funcCounts.push_back(0);
    }
    return res.first;
  };

  // Create the graph.
  for (auto &c : ctx.arg.callGraphProfile) {
    const InputSection *fromSB = c.first.first;
    const InputSection *toSB = c.first.second;
    // Ignore edges between input sections belonging to different sections.
    if (getOutputSection(ctx, fromSB) != getOutputSection(ctx, toSB))
      continue;

    uint64_t weight = c.second;
    // Ignore edges with zero weight.
    if (weight == 0)
      continue;

    size_t from = getOrCreateNode(fromSB);
    size_t to = getOrCreateNode(toSB);
    // Ignore self-edges (recursive calls).
    if (from == to)
      continue;

    callCounts.push_back({from, to, weight});
    // Assume that the jump is at the middle of the input section. The profile
    // data does not contain jump offsets.
    callOffsets.push_back((funcSizes[from] + 1) / 2);
    funcCounts[to] += weight;
  }

  // Run the layout algorithm.
  std::vector<uint64_t> sortedSections = codelayout::computeCacheDirectedLayout(
      funcSizes, funcCounts, callCounts, callOffsets);

  // Create the final order.
  SectionPriorities orderMap;
  int curOrder = -sortedSections.size();
  for (uint64_t secIdx : sortedSections)
    orderMap.push_back({sections[secIdx], curOrder++});

  return orderMap;
}

// Sort sections by the call graph profile, with the C³ or the
// Cache-Directed-Sort ordering algorithm.
SectionPriorities elf::computeCallGraphProfileOrder(Ctx &ctx) {
  if (ctx.arg.callGraphProfileSort == CGProfileSortKind::Cdsort)
    return computeCacheDirectedSortOrder(ctx);
  return CallGraphSort(ctx).run();
}
