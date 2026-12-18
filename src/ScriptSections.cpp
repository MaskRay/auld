//===- ScriptSections.cpp - lld's LinkerScript::processSectionCommands ----===//

// Assigns input sections to the input section descriptions of the script.
// lld visits the descriptions in order and each takes the sections no earlier
// one took. Here every section looks for its first description, per source in
// parallel, and the few order-dependent rules run serially afterwards.

#include "InputSources.h"
#include "LinkerScript.h"
#include "OutputSections.h"
#include "SectionOrder.h"
#include "Support/Parallel.h"
#include "SyntheticSections.h"
#include "Target.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

bool InputSectionDescription::matchesFile(const InputFile &file) const {
  if (filePat.isTrivialMatchAll())
    return true;
  if (matchType == MatchType::WholeArchive)
    return filePat.match(file.archiveName);
  if (matchType == MatchType::ArchivesExcluded && !file.archiveName.empty())
    return false;
  return filePat.match(file.getNameForScript());
}

bool SectionPattern::excludesFile(const InputFile &file) const {
  if (excludedFilePat.empty())
    return false;
  return excludedFilePat.match(file.getNameForScript());
}

bool LinkerScript::shouldKeep(const InputSection *s) const {
  StringRef name = s->name();
  for (InputSectionDescription *id : keptSections)
    if ((uint64_t(s->flags) & id->withFlags) == id->withFlags &&
        (s->flags & id->withoutFlags) == 0)
      for (const SectionPattern &p : id->sectionPatterns)
        if (p.sectionPat.match(name)) {
          if (id->matchesFile(*s->file))
            return true;
          // The file test is the description's: try the next one.
          break;
        }
  return false;
}

const OutputSectionDesc *LinkerScript::findOutputDesc(StringRef name) const {
  for (SectionCommand *cmd : sectionCommands)
    if (auto *osd = dyn_cast<OutputSectionDesc>(cmd))
      if (osd->name == name)
        return osd;
  return nullptr;
}

namespace {
constexpr uint32_t noPat = UINT32_MAX;

// An output section description or a section class, in lld's processing
// order: the members of OVERWRITE_SECTIONS, then the script in order.
struct Owner {
  OutputSectionDesc *osd = nullptr;
  SectionClassDesc *scd = nullptr;
  // What a claimed section's parent becomes: the output section, or a
  // placeholder that stands for the class.
  OutputSection *parent = nullptr;
  uint32_t endPat = 0;
  bool enabled = true;
  bool discard = false;
  bool overwrite = false;
  bool constrained = false;
  bool hasClassRef = false;
};

// The patterns of an input description whose matches are in input order: one
// SORT pattern, or a maximal run of patterns without SORT.
struct Unit {
  InputSectionDescription *isd;
  const SectionPattern *sortPat;
  uint32_t owner;
  bool constrained;
  bool discard;
  bool isClass;
  uint32_t count = 0;
  InputSection **dest = nullptr;
};

struct Pattern {
  const SectionPattern *pat;
  const InputSectionDescription *isd;
  uint32_t unit;
  uint32_t owner;
  uint32_t isdIndex;
};

// What a worker knows about the file whose sections it is matching.
struct FileCache {
  FileCache(size_t numIsds, size_t numPats) : isd(numIsds), pat(numPats) {}
  void setFile(const InputFile *f) {
    if (f == file)
      return;
    file = f;
    std::fill(isd.begin(), isd.end(), 0);
    std::fill(pat.begin(), pat.end(), 0);
  }
  const InputFile *file = nullptr;
  // 0: not asked yet, 1: yes, 2: no.
  SmallVector<uint8_t, 0> isd, pat;
};

// Finds the first pattern, in processing order, that takes a section. The
// name selects the candidates: literal names by hash, globs by their literal
// prefix, and the globs without one are tried on every section.
class SectionMatcher {
public:
  SmallVector<Owner, 0> owners;
  SmallVector<Unit, 0> units;
  SmallVector<Pattern, 0> pats;
  uint32_t numIsds = 0;

  void add(Owner owner, ArrayRef<InputSectionDescription *> isds);
  void finish();
  uint32_t match(const InputSection &sec, StringRef name, uint32_t minPat,
                 FileCache &fc) const;
  // --enable-non-contiguous-regions: the first pattern of every description
  // that takes the section, in processing order.
  void matchAll(const InputSection &sec, StringRef name, FileCache &fc,
                SmallVector<uint32_t, 0> &out) const;
  // Where a potential spill is in the processing order: a unit's is twice
  // its index plus one, a CLASS reference's is in classRefOrder.
  DenseMap<const InputSectionDescription *, uint32_t> classRefOrder;

private:
  struct Glob {
    uint32_t pat;
    // Null if the prefix is the whole test.
    const SingleStringMatcher *m;
  };
  struct Prefix {
    StringRef str;
    // The longest proper prefix that is also in the list, or -1.
    int32_t parent;
    uint32_t begin, end;
  };
  struct Literal {
    StringRef name;
    uint32_t pat;
  };
  struct PrefixedGlob {
    StringRef prefix;
    Glob glob;
  };

  bool accepts(uint32_t p, const InputSection &sec, FileCache &fc) const;
  template <class F> void forCandidates(StringRef name, F consider) const;

  SmallVector<Literal, 0> literals;
  // The lengths of the literal names: most section names have another.
  uint64_t literalSizes = 0;
  bool longLiterals = false;
  SmallVector<PrefixedGlob, 0> prefixed;
  DenseMap<StringRef, std::pair<uint32_t, uint32_t>> literalRanges;
  SmallVector<Prefix, 0> prefixes;
  SmallVector<Glob, 0> globs;
  SmallVector<Glob, 0> always;
};
} // namespace

void SectionMatcher::add(Owner owner,
                         ArrayRef<InputSectionDescription *> isds) {
  uint32_t ownerIdx = owners.size();
  for (InputSectionDescription *isd : isds) {
    if (!isd->classRef.empty()) {
      owner.hasClassRef = true;
      classRefOrder[isd] = 2 * units.size();
      continue;
    }
    uint32_t isdIndex = numIsds++;
    bool open = false;
    for (const SectionPattern &pat : isd->sectionPatterns) {
      bool sorted = pat.sortOuter != SortSectionPolicy::Default;
      if (sorted || !open)
        units.push_back({isd, sorted ? &pat : nullptr, ownerIdx,
                         owner.constrained, owner.discard,
                         owner.scd != nullptr});
      open = !sorted;
      uint32_t p = pats.size();
      pats.push_back(
          {&pat, isd, uint32_t(units.size() - 1), ownerIdx, isdIndex});
      for (const SingleStringMatcher &m : pat.sectionPat.getPatterns()) {
        if (m.isLiteral())
          literals.push_back({m.prefix(), p});
        else if (m.prefix().empty())
          always.push_back({p, m.isTrivialMatchAll() ? nullptr : &m});
        else
          prefixed.push_back(
              {m.prefix(), {p, m.isPrefixOnly() ? nullptr : &m}});
      }
    }
  }
  owner.endPat = pats.size();
  owners.push_back(owner);
}

void SectionMatcher::finish() {
  std::stable_sort(
      literals.begin(), literals.end(),
      [](const Literal &a, const Literal &b) { return a.name < b.name; });
  for (uint32_t i = 0, e = literals.size(); i != e;) {
    uint32_t j = i;
    while (j != e && literals[j].name == literals[i].name)
      ++j;
    literalRanges[literals[i].name] = {i, j};
    size_t size = literals[i].name.size();
    if (size < 64)
      literalSizes |= uint64_t(1) << size;
    else
      longLiterals = true;
    i = j;
  }

  std::stable_sort(prefixed.begin(), prefixed.end(),
                   [](const PrefixedGlob &a, const PrefixedGlob &b) {
                     return a.prefix < b.prefix;
                   });
  SmallVector<int32_t, 0> stack;
  for (const PrefixedGlob &g : prefixed) {
    if (prefixes.empty() || prefixes.back().str != g.prefix) {
      while (!stack.empty() &&
             !g.prefix.starts_with(prefixes[stack.back()].str))
        stack.pop_back();
      prefixes.push_back({g.prefix, stack.empty() ? -1 : stack.back(),
                          uint32_t(globs.size()), 0});
      stack.push_back(prefixes.size() - 1);
    }
    globs.push_back(g.glob);
    prefixes.back().end = globs.size();
  }
}

// The tests of lld's computeInputSections other than the section name.
bool SectionMatcher::accepts(uint32_t p, const InputSection &sec,
                             FileCache &fc) const {
  const Pattern &pt = pats[p];
  if (!owners[pt.owner].enabled)
    return false;
  const InputSectionDescription &isd = *pt.isd;
  if ((uint64_t(sec.flags) & isd.withFlags) != isd.withFlags ||
      (sec.flags & isd.withoutFlags) != 0)
    return false;
  if (!isd.filePat.isTrivialMatchAll()) {
    uint8_t &state = fc.isd[pt.isdIndex];
    if (state == 0)
      state = isd.matchesFile(*sec.file) ? 1 : 2;
    if (state == 2)
      return false;
  }
  if (!pt.pat->excludedFilePat.empty()) {
    uint8_t &state = fc.pat[p];
    if (state == 0)
      state = pt.pat->excludesFile(*sec.file) ? 2 : 1;
    if (state == 2)
      return false;
  }
  return true;
}

// Calls consider for the patterns whose names may match: literal names by
// hash, globs by their literal prefix, and the globs without one.
template <class F>
void SectionMatcher::forCandidates(StringRef name, F consider) const {
  if (name.size() < 64 ? (literalSizes >> name.size()) & 1 : longLiterals)
    if (auto it = literalRanges.find(name); it != literalRanges.end())
      for (uint32_t i = it->second.first; i != it->second.second; ++i)
        consider(Glob{literals[i].pat, nullptr});

  // The largest prefix that is not above the name: every prefix of the name
  // in the list is that one or among its ancestors.
  size_t lo = 0, hi = prefixes.size();
  while (lo != hi) {
    size_t mid = (lo + hi) / 2;
    if (prefixes[mid].str <= name)
      lo = mid + 1;
    else
      hi = mid;
  }
  for (int32_t i = int32_t(lo) - 1; i >= 0; i = prefixes[i].parent) {
    const Prefix &pre = prefixes[i];
    if (name.starts_with(pre.str))
      for (uint32_t j = pre.begin; j != pre.end; ++j)
        consider(globs[j]);
  }

  for (const Glob &g : always)
    consider(g);
}

uint32_t SectionMatcher::match(const InputSection &sec, StringRef name,
                               uint32_t minPat, FileCache &fc) const {
  uint32_t best = noPat;
  forCandidates(name, [&](const Glob &g) {
    if (g.pat < best && g.pat >= minPat && (!g.m || g.m->match(name)) &&
        accepts(g.pat, sec, fc))
      best = g.pat;
  });
  return best;
}

void SectionMatcher::matchAll(const InputSection &sec, StringRef name,
                              FileCache &fc,
                              SmallVector<uint32_t, 0> &out) const {
  out.clear();
  forCandidates(name, [&](const Glob &g) {
    if ((!g.m || g.m->match(name)) && accepts(g.pat, sec, fc))
      out.push_back(g.pat);
  });
  std::sort(out.begin(), out.end());
  // A description takes a section once, by its first pattern.
  size_t n = 0;
  for (uint32_t p : out)
    if (n == 0 || pats[out[n - 1]].isdIndex != pats[p].isdIndex)
      out[n++] = p;
  out.resize(n);
}

static void sortSections(MutableArrayRef<InputSection *> vec,
                         SortSectionPolicy k) {
  auto alignmentComparator = [](InputSection *a, InputSection *b) {
    // ">" is not a mistake. Sections with larger alignments are placed
    // before sections with smaller alignments in order to reduce the
    // amount of padding necessary. This is compatible with GNU.
    return a->p2align > b->p2align;
  };
  auto nameComparator = [](InputSection *a, InputSection *b) {
    return a->name() < b->name();
  };
  auto priorityComparator = [](InputSection *a, InputSection *b) {
    return getPriority(a->name()) < getPriority(b->name());
  };

  switch (k) {
  case SortSectionPolicy::Default:
  case SortSectionPolicy::None:
    return;
  case SortSectionPolicy::Alignment:
    return std::stable_sort(vec.begin(), vec.end(), alignmentComparator);
  case SortSectionPolicy::Name:
    return std::stable_sort(vec.begin(), vec.end(), nameComparator);
  case SortSectionPolicy::Priority:
    return std::stable_sort(vec.begin(), vec.end(), priorityComparator);
  case SortSectionPolicy::Reverse:
    return std::reverse(vec.begin(), vec.end());
  }
}

// Sort sections as instructed by SORT-family commands and --sort-section
// option. Because SORT-family commands can be nested at most two depth
// (e.g. SORT_BY_NAME(SORT_BY_ALIGNMENT(.text.*))) and because the command
// line option is respected even if a SORT command is given, the exact
// behavior we have here is a bit complicated. Here are the rules.
//
// 1. If two SORT commands are given, --sort-section is ignored.
// 2. If one SORT command is given, and if it is not SORT_NONE,
//    --sort-section is handled as an inner SORT command.
// 3. If one SORT command is given, and if it is SORT_NONE, don't sort.
// 4. If no SORT command is given, sort according to --sort-section.
static void sortInputSections(Ctx &ctx, MutableArrayRef<InputSection *> vec,
                              SortSectionPolicy outer,
                              SortSectionPolicy inner) {
  if (outer == SortSectionPolicy::None)
    return;

  if (inner == SortSectionPolicy::Default)
    sortSections(vec, ctx.arg.sortSection);
  else
    sortSections(vec, inner);
  sortSections(vec, outer);
}

// lld's LinkerScript::discard without the dependent sections. The section's
// entry in its file becomes the sentinel, which makes its local symbols
// undefined.
static void discardSection(Ctx &ctx, InputSection &s) {
  s.markDead();
  s.parent = nullptr;
  if (s.shndx)
    s.file->dropSection(s.shndx, ctx.discardedSec);
}

static void discardWithDependents(Ctx &ctx, InputSection &s) {
  for (InputSection *sec : s.dependentSections())
    discardWithDependents(ctx, *sec);
  discardSection(ctx, s);
}

void LinkerScript::processSectionCommands() {
  SectionMatcher m;
  bool hasDescs = !overwriteSections.empty();
  for (SectionCommand *cmd : sectionCommands)
    hasDescs |= !isa<SymbolAssignment>(cmd);
  if (!hasDescs) {
    for (SectionCommand *cmd : sectionCommands)
      ctx.sectionCommands.push_back({nullptr, cast<SymbolAssignment>(cmd)});
    return;
  }

  // With --enable-non-contiguous-regions a section goes to its first
  // description and leaves a potential spill in every later one.
  const bool multi = ctx.arg.enableNonContiguousRegions;
  if (multi && !overwriteSections.empty())
    ErrAlways(ctx) << "OVERWRITE_SECTIONS cannot be used with "
                      "--enable-non-contiguous-regions";

  // The owners in processing order. A description that OVERWRITE_SECTIONS
  // replaces is never processed.
  auto makeOwner = [&](OutputSectionDesc *osd, bool overwrite) {
    Owner o;
    o.osd = osd;
    o.parent = getOutputSection(*osd);
    o.discard = osd->name == "/DISCARD/";
    o.overwrite = overwrite;
    o.constrained =
        !o.discard && osd->constraint != ConstraintKind::NoConstraint;
    SmallVector<InputSectionDescription *, 0> isds;
    for (SectionCommand *sub : osd->commands)
      if (auto *isd = dyn_cast<InputSectionDescription>(sub))
        isds.push_back(isd);
    m.add(o, isds);
  };
  DenseSet<StringRef> overwritten;
  DenseSet<const OutputSection *> classParents;
  for (OutputSectionDesc *osd : overwriteSections) {
    makeOwner(osd, true);
    if (osd->name != "/DISCARD/")
      overwritten.insert(osd->name);
  }
  size_t numOverwrite = m.owners.size();
  for (SectionCommand *cmd : sectionCommands) {
    if (auto *osd = dyn_cast<OutputSectionDesc>(cmd)) {
      makeOwner(osd, false);
      if (overwritten.count(osd->name))
        m.owners.back().enabled = false;
    } else if (auto *scd = dyn_cast<SectionClassDesc>(cmd)) {
      Owner o;
      o.scd = scd;
      o.parent = make<OutputSection>(ctx, scd->sc.name, 0, 0);
      classParents.insert(o.parent);
      m.add(o, {scd->sc.commands.data, scd->sc.commands.size});
    }
  }
  m.finish();
  for (Owner &o : m.owners)
    if (o.constrained && o.hasClassRef)
      ErrAlways(ctx) << "ONLY_IF_RO and ONLY_IF_RW with CLASS"
                        " is not supported yet";

  InputSources sources(ctx);
  const bool stripDebug = ctx.arg.strip != StripPolicy::None;
  const size_t numSources = sources.size();
  const size_t numUnits = m.units.size();
  const size_t numOwners = m.owners.size();
  claims.resize(numSources);
  for (size_t i = 0; i != numSources; ++i) {
    size_t n = sources.numIndices(i);
    claims[i] = allocN<uint32_t>(n);
    memset(claims[i], 0, n * sizeof(uint32_t));
  }
  // ONLY_IF_RO and ONLY_IF_RW: whether an owner claimed a writable section.
  std::unique_ptr<std::atomic<uint8_t>[]> writable(
      new std::atomic<uint8_t>[numOwners]());

  // What a section is to the descriptions after its first, with `multi`.
  struct Extra {
    uint32_t idx;
    uint32_t unit;
    // Listed: a later CLASS definition lists it too. Take: the first
    // description after a CLASS definition makes it its own. Spill: a
    // potential spill.
    enum Kind : uint8_t { Listed, Take, Spill } kind;
  };
  SmallVector<SmallVector<Extra, 0>, 0> extras(numSources);

  // Claims for the sections of `owner` again, from the patterns after it;
  // for every section if owner is noPat.
  auto matchSections = [&](uint32_t owner) {
    const uint32_t minPat = owner == noPat ? 0 : m.owners[owner].endPat;
    parallelFor(ctx, 0, numSources, [&](size_t source) {
      FileCache fc(m.numIsds, m.pats.size());
      uint32_t *claimed = claims[source];
      SmallVector<uint32_t, 0> all;
      SmallVector<Extra, 0> &extra = extras[source];
      extra.clear();
      auto noteWritable = [&](const Unit &unit, const InputSection *sec) {
        if (unit.constrained && (sec->flags & SHF_WRITE))
          writable[unit.owner].store(1, std::memory_order_relaxed);
      };
      sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
        if (owner == noPat) {
          claimed[idx] = 0;
          // For --emit-relocs we have to ignore entries like
          //   .rela.dyn : { *(.rela.data) }
          // which are common because they are in the default bfd script.
          if (!sec->isLive() || sec->parent ||
              (isStaticRelSecType(sec->type) && sec->getRelocatedSection()))
            return;
          // --strip-debug and --strip-all drop the debug sections.
          if (LLVM_UNLIKELY(stripDebug) && isDebugSection(*sec))
            return;
        } else if (claimed[idx] == 0 ||
                   m.units[claimed[idx] - 1].owner != owner) {
          return;
        }
        fc.setFile(sec->file);
        if (multi) {
          m.matchAll(*sec, sec->name(), fc, all);
          bool inClass = false;
          for (uint32_t p : all) {
            uint32_t u = m.pats[p].unit;
            const Unit &unit = m.units[u];
            if (claimed[idx] == 0) {
              claimed[idx] = u + 1;
              inClass = unit.isClass;
              // Dead from here on.
              if (unit.discard)
                break;
            } else if (unit.discard) {
              // Disallow spilling into /DISCARD/.
              continue;
            } else if (unit.isClass) {
              extra.push_back({idx, u, Extra::Listed});
            } else {
              extra.push_back({idx, u, inClass ? Extra::Take : Extra::Spill});
              inClass = false;
            }
            noteWritable(unit, sec);
          }
          return;
        }
        uint32_t p = m.match(*sec, sec->name(), minPat, fc);
        if (p == noPat) {
          claimed[idx] = 0;
          return;
        }
        uint32_t u = m.pats[p].unit;
        claimed[idx] = u + 1;
        noteWritable(m.units[u], sec);
      });
    });
  };

  // True if owner `k` has a writable section that no /DISCARD/ before it
  // takes along as a dependent section: lld has discarded those by then.
  auto hasWritable = [&](uint32_t k) {
    for (size_t source = 0; source != numSources; ++source) {
      const uint32_t *claimed = claims[source];
      DenseSet<const InputSection *> dead;
      if (source != 0 && source <= sources.numObjs &&
          ctx.objectFiles[source - 1]->dependents) {
        auto kill = [&](auto &self, InputSection &s) -> void {
          for (InputSection *d : s.dependentSections())
            if (d->isLive() && dead.insert(d).second)
              self(self, *d);
        };
        sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
          if (uint32_t c = claimed[idx];
              c && m.units[c - 1].discard && m.units[c - 1].owner < k)
            kill(kill, *sec);
        });
      }
      bool found = false;
      ArrayRef<Extra> extra = extras[source];
      sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
        uint32_t c = claimed[idx];
        bool owned = c && m.units[c - 1].owner == k;
        for (; !extra.empty() && extra[0].idx == idx; extra = extra.slice(1))
          owned |= m.units[extra[0].unit].owner == k;
        found |= owned && (sec->flags & SHF_WRITE) && !dead.count(sec);
      });
      if (found)
        return true;
    }
    return false;
  };
  auto discardsBefore = [&](uint32_t k) {
    for (uint32_t j = 0; j != k; ++j)
      if (m.owners[j].discard && m.owners[j].enabled)
        return true;
    return false;
  };

  // This is for ONLY_IF_RO and ONLY_IF_RW. An output section directive
  // ".foo : ONLY_IF_R[OW] { ... }" is handled only if all member input
  // sections satisfy a given constraint. If not, a directive is handled
  // as if it wasn't present from the beginning.
  for (bool again = true; again;) {
    again = false;
    for (size_t i = 0; i != numOwners; ++i)
      writable[i].store(0, std::memory_order_relaxed);
    matchSections(noPat);
    for (uint32_t k = 0; k != numOwners; ++k) {
      Owner &o = m.owners[k];
      if (!o.constrained || !o.enabled)
        continue;
      bool isRW = writable[k].load(std::memory_order_relaxed);
      if (isRW && discardsBefore(k))
        isRW = hasWritable(k);
      if (isRW == (o.osd->constraint == ConstraintKind::ReadWrite))
        continue;
      o.enabled = false;
      if (multi) {
        // Every later description may have a spill of its sections.
        again = true;
        break;
      }
      if (!o.overwrite) {
        matchSections(k);
        continue;
      }
      // A failed member of OVERWRITE_SECTIONS replaces nothing: start over
      // with the descriptions of its name enabled.
      bool other = false;
      for (size_t j = 0; j != numOverwrite; ++j)
        other |= j != k && m.owners[j].enabled && !m.owners[j].discard &&
                 m.owners[j].osd->name == o.osd->name;
      if (other)
        continue;
      for (size_t j = numOverwrite; j != numOwners; ++j)
        if (m.owners[j].osd && m.owners[j].osd->name == o.osd->name)
          m.owners[j].enabled = again = true;
      if (again)
        break;
      matchSections(k);
    }
  }

  // Count per source and unit; /DISCARD/ takes dependent sections along.
  struct UnitCount {
    uint32_t unit;
    uint32_t count;
  };
  const size_t numThreads = ctx.pool.threadCount();
  std::unique_ptr<uint32_t[]> scratch(new uint32_t[numThreads * numUnits]());
  SmallVector<ArrayRef<UnitCount>, 0> counts(numSources);
  // The dependent sections that die with a discarded section.
  SmallVector<SmallVector<InputSection *, 0>, 0> killed(numSources);
  bool anyDiscard = false;
  for (Owner &o : m.owners)
    anyDiscard |= o.discard && o.enabled;
  parallelFor(ctx, 0, numSources, [&](size_t source) {
    uint32_t *claimed = claims[source];
    if (anyDiscard && source != 0 && source <= sources.numObjs &&
        ctx.objectFiles[source - 1]->dependents) {
      // Dependents die with the first /DISCARD/ that takes their section. A
      // later description does not see them; an earlier one keeps them.
      SmallVector<std::pair<uint32_t, InputSection *>, 0> discarded;
      sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
        if (uint32_t c = claimed[idx]; c && m.units[c - 1].discard)
          discarded.push_back({m.units[c - 1].owner, sec});
      });
      std::stable_sort(discarded.begin(), discarded.end(),
                       [](auto &a, auto &b) { return a.first < b.first; });
      auto kill = [&](auto &self, InputSection &s, uint32_t owner) -> void {
        for (InputSection *d : s.dependentSections()) {
          if (!d->isLive())
            continue;
          d->markDead();
          uint32_t c = claimed[d->shndx];
          if (c && m.units[c - 1].owner > owner)
            claimed[d->shndx] = c = 0;
          // An earlier description keeps the section; it is placed first.
          if (!c || !m.units[c - 1].discard)
            killed[source].push_back(d);
          self(self, *d, owner);
        }
      };
      for (auto [owner, sec] : discarded)
        kill(kill, *sec, owner);
    }

    uint32_t *cnt = &scratch[threadIndex * numUnits];
    SmallVector<uint32_t, 0> touched;
    for (size_t idx = 0, e = sources.numIndices(source); idx != e; ++idx)
      if (uint32_t c = claimed[idx])
        if (cnt[c - 1]++ == 0)
          touched.push_back(c - 1);
    for (const Extra &e : extras[source])
      if (cnt[e.unit]++ == 0)
        touched.push_back(e.unit);
    UnitCount *out = allocN<UnitCount>(touched.size());
    for (size_t i = 0; i != touched.size(); ++i) {
      out[i] = {touched[i], cnt[touched[i]]};
      cnt[touched[i]] = 0;
    }
    counts[source] = {out, touched.size()};
  });

  // Serial: where each source's sections go in each unit.
  for (ArrayRef<UnitCount> c : counts)
    for (const UnitCount &uc : c) {
      uint32_t n = uc.count;
      const_cast<UnitCount &>(uc).count = m.units[uc.unit].count;
      m.units[uc.unit].count += n;
    }
  for (size_t u = 0; u != numUnits;) {
    InputSectionDescription *isd = m.units[u].isd;
    size_t e = u, total = 0;
    for (; e != numUnits && m.units[e].isd == isd; ++e)
      total += m.units[e].count;
    InputSection **secs =
        m.units[u].discard ? nullptr : allocN<InputSection *>(total);
    isd->sections = {secs, secs ? total : 0};
    for (; u != e; ++u) {
      m.units[u].dest = secs;
      if (secs)
        secs += m.units[u].count;
    }
  }

  // A potential spill, and where its description is in processing order.
  struct SpillRecord {
    InputSection *sec;
    PotentialSpillSection *spill;
    uint32_t order;
  };
  SmallVector<SmallVector<SpillRecord, 0>, 0> spills(numSources + 1);

  // Place.
  parallelFor(ctx, 0, numSources, [&](size_t source) {
    uint32_t *cursor = &scratch[threadIndex * numUnits];
    for (const UnitCount &uc : counts[source])
      cursor[uc.unit] = uc.count;
    const uint32_t *claimed = claims[source];
    ArrayRef<Extra> extra = extras[source];
    sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
      uint32_t c = claimed[idx];
      if (!c)
        return;
      const Unit &unit = m.units[c - 1];
      if (unit.discard) {
        discardSection(ctx, *sec);
        return;
      }
      unit.dest[cursor[c - 1]++] = sec;
      sec->parent = m.owners[unit.owner].parent;
      for (; !extra.empty() && extra[0].idx == idx; extra = extra.slice(1)) {
        const Unit &unit = m.units[extra[0].unit];
        InputSection *s = sec;
        if (extra[0].kind == Extra::Spill) {
          auto *pss = make<PotentialSpillSection>(*sec, *unit.isd);
          pss->parent = m.owners[unit.owner].parent;
          spills[source].push_back({sec, pss, 2 * extra[0].unit + 1});
          s = pss;
        } else if (extra[0].kind == Extra::Take) {
          sec->parent = m.owners[unit.owner].parent;
        }
        unit.dest[cursor[extra[0].unit]++] = s;
      }
    });
    for (InputSection *sec : killed[source]) {
      // lld's finalizeInputSections gives a dead section that an earlier
      // description placed its parent back.
      OutputSection *parent = claimed[sec->shndx] ? sec->parent : nullptr;
      discardSection(ctx, *sec);
      sec->parent = parent;
    }
  });
  for (ArrayRef<InputSection *> v : killed)
    for (InputSection *sec : v)
      if (sec->parent)
        deadPlaced.push_back(sec);

  // lld's discardSynthetic: while the synthetic .ARM.exidx lives, a /DISCARD/
  // description also takes the .ARM.exidx input sections it matches.
  if (ARMExidxSyntheticSection *ex = ctx.in.armExidx;
      ex && any_of(m.owners, [](const Owner &o) { return o.discard; })) {
    const size_t idx = std::find(ctx.syntheticSections.begin(),
                                 ctx.syntheticSections.end(), ex) -
                       ctx.syntheticSections.begin();
    const uint32_t exClaim = claims[numSources - 1][idx];
    FileCache fc(m.numIsds, m.pats.size());
    SmallVector<uint32_t, 0> all;
    for (InputSection *sec : ex->exidxSections) {
      if (!sec->isLive())
        continue;
      fc.setFile(sec->file);
      m.matchAll(*sec, sec->name(), fc, all);
      auto it = std::find_if(all.begin(), all.end(), [&](uint32_t p) {
        return m.owners[m.pats[p].owner].discard;
      });
      if (it == all.end())
        continue;
      uint32_t owner = m.pats[*it].owner;
      if (!exClaim || !m.units[exClaim - 1].discard ||
          m.units[exClaim - 1].owner > owner)
        discardWithDependents(ctx, *sec);
    }
  }

  // Matched sections are ordered by radix sort with the keys being (SORT*,
  // --sort-section, input order), where SORT* (if present) is most
  // significant; the others by (--sort-section, input order).
  parallelFor(ctx, 0, numUnits, [&](size_t u) {
    const Unit &unit = m.units[u];
    if (!unit.dest || unit.count < 2)
      return;
    MutableArrayRef<InputSection *> secs(unit.dest, unit.count);
    if (unit.sortPat)
      sortInputSections(ctx, secs, unit.sortPat->sortOuter,
                        unit.sortPat->sortInner);
    else
      sortInputSections(ctx, secs, ctx.arg.sortSection,
                        SortSectionPolicy::None);
  });

  if (ctx.in.shStrTab && !ctx.in.shStrTab->isLive())
    ErrAlways(ctx) << "discarding .shstrtab section is not allowed";

  // lld's createInputSectionList for a CLASS reference: the sections of the
  // class with the reference's flags.
  auto resolveClassRef = [&](InputSectionDescription *isd, const Owner &o) {
    isd->sections = {};
    SectionClassDesc *scd = sectionClasses.lookup(isd->classRef);
    if (!scd) {
      Err(ctx) << "undefined section class '" << isd->classRef << "'";
      return;
    }
    if (!scd->sc.assigned) {
      Err(ctx) << "section class '" << isd->classRef << "' referenced by '"
               << o.osd->name << "' before class definition";
      return;
    }
    SmallVector<InputSection *, 0> ret;
    for (InputSectionDescription *def : scd->sc.commands)
      for (InputSection *sec : def->sections) {
        if ((uint64_t(sec->flags) & isd->withFlags) != isd->withFlags ||
            (sec->flags & isd->withoutFlags) != 0)
          continue;
        bool isSpill = sec->parent && !classParents.count(sec->parent);
        if (!sec->parent || (isSpill && o.discard)) {
          Err(ctx) << "section '" << sec->name()
                   << "' cannot spill from/to /DISCARD/";
          continue;
        }
        // The section has its place: this is where it may spill to.
        if (isSpill) {
          auto *pss = make<PotentialSpillSection>(*sec, *isd);
          spills[numSources].push_back({sec, pss, m.classRefOrder.lookup(isd)});
          sec = pss;
        }
        ret.push_back(sec);
      }
    InputSection **secs = allocN<InputSection *>(ret.size());
    std::copy(ret.begin(), ret.end(), secs);
    isd->sections = {secs, ret.size()};
    for (InputSection *sec : ret) {
      if (o.discard) {
        discardWithDependents(ctx, *sec);
      } else {
        sec->parent = o.parent;
      }
    }
  };

  // The rest of lld's `process`. Returns false for /DISCARD/ and for an
  // unmet constraint: the description stays in the list without commands.
  auto process = [&](Owner &o) {
    OutputSectionDesc *osd = o.osd;
    OutputSection *osec = o.parent;
    if (o.hasClassRef)
      for (SectionCommand *sub : osd->commands)
        if (auto *isd = dyn_cast<InputSectionDescription>(sub))
          if (!isd->classRef.empty())
            resolveClassRef(isd, o);
    if (o.discard || !o.enabled)
      return false;

    // Handle subalign (e.g. ".foo : SUBALIGN(32) { ... }"). If subalign
    // is given, input sections are aligned to that value, whether the
    // given value is larger or smaller than the original section alignment.
    uint32_t subalign =
        osd->subalignExpr ? eval(osd->subalignExpr).getValue() : 0;
    for (SectionCommand *sub : osd->commands) {
      LayoutCommand &lc = osec->commands.emplace_back();
      lc.ast = sub;
      if (auto *isd = dyn_cast<InputSectionDescription>(sub)) {
        lc.sections = isd->sections;
        if (osd->subalignExpr)
          for (InputSection *s : isd->sections)
            s->setAddralign(subalign);
      }
    }
    return true;
  };

  // Process OVERWRITE_SECTIONS first so that it can overwrite the main script
  // or orphans.
  DenseMap<StringRef, OutputSectionDesc *> map;
  uint32_t index = 0;
  size_t k = 0;
  for (; k != numOverwrite; ++k) {
    Owner &o = m.owners[k];
    if (process(o) && !map.try_emplace(o.osd->name, o.osd).second)
      Warn(ctx) << "OVERWRITE_SECTIONS specifies duplicate " << o.osd->name;
  }
  for (SectionCommand *cmd : sectionCommands) {
    if (auto *assign = dyn_cast<SymbolAssignment>(cmd)) {
      ctx.sectionCommands.push_back({nullptr, assign});
    } else if (auto *osd = dyn_cast<OutputSectionDesc>(cmd)) {
      Owner &o = m.owners[k++];
      if (OutputSectionDesc *overwrite = map.lookup(osd->name)) {
        Log(ctx) << overwrite->location << " overwrites " << osd->name;
        overwrite->osec->sectionIndex = index++;
        ctx.sectionCommands.push_back({overwrite->osec, nullptr});
      } else {
        if (process(o))
          o.parent->sectionIndex = index++;
        ctx.sectionCommands.push_back({o.parent, nullptr});
      }
    } else {
      cast<SectionClassDesc>(cmd)->sc.assigned = true;
      ++k;
    }
  }

  // The potential spills of each section, in the order of the descriptions.
  SmallVector<SpillRecord, 0> records;
  for (auto &v : spills)
    records.append(v.begin(), v.end());
  std::stable_sort(records.begin(), records.end(),
                   [](const SpillRecord &a, const SpillRecord &b) {
                     return a.order < b.order;
                   });
  for (const SpillRecord &r : records) {
    auto [it, inserted] = potentialSpillLists.try_emplace(
        r.sec, PotentialSpillList{r.spill, r.spill});
    if (!inserted)
      it->second.tail = it->second.tail->next = r.spill;
  }

  // Check that input sections cannot spill into or out of INSERT,
  // since the semantics are nebulous. This is also true for OVERWRITE_SECTIONS,
  // but no check is needed, since the order of processing ensures they cannot
  // legally reference classes.
  if (!potentialSpillLists.empty()) {
    DenseSet<StringRef> insertNames;
    for (InsertCommand &ic : insertCommands)
      for (StringRef name : ic.names)
        insertNames.insert(name);
    for (Command &cmd : ctx.sectionCommands) {
      OutputSection *os = cmd.osec;
      if (!os || !insertNames.count(os->name))
        continue;
      for (LayoutCommand &lc : os->commands)
        if (lc.ast && lc.isInput())
          for (InputSection *isec : lc.sections)
            if (isec->kind == InputSection::Spill ||
                potentialSpillLists.count(isec))
              Err(ctx) << "section '" << isec->name()
                       << "' cannot spill from/to INSERT section '" << os->name
                       << "'";
    }
  }

  // If an OVERWRITE_SECTIONS specified output section is not in
  // sectionCommands, append it to the end. The section will be inserted by
  // orphan placement.
  for (k = 0; k != numOverwrite; ++k) {
    const Owner &o = m.owners[k];
    if (!o.discard && o.enabled && o.parent->sectionIndex == UINT32_MAX)
      ctx.sectionCommands.push_back({o.parent, nullptr});
  }

  // Input sections cannot have a section class parent past this point; they
  // must have been assigned to an output section.
  // lld walks a DenseMap keyed by the class name.
  DenseMap<StringRef, const Owner *> classes;
  for (const Owner &o : m.owners)
    if (o.scd)
      classes.try_emplace(o.scd->sc.name, &o);
  for (auto [_, op] : classes) {
    const Owner &o = *op;
    for (InputSectionDescription *isd : o.scd->sc.commands)
      for (InputSection *sec : isd->sections)
        if (sec->parent == o.parent) {
          Err(ctx) << "section class '" << o.scd->sc.name
                   << "' is unreferenced";
          goto nextClass;
        }
  nextClass:;
  }
}
