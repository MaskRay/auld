//===- ScriptSections.cpp - lld's LinkerScript::processSectionCommands ----===//

// Assigns input sections to the input section descriptions of the script.
// As in lld, the descriptions are processed in order and each takes the
// sections no earlier one took; which descriptions match a section by name,
// file and flags is found first, in parallel.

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

// The tests of lld's computeInputSections other than the section name.
static bool accepts(const InputSectionDescription &isd,
                    const SectionPattern &pat, const InputSection &sec) {
  return (uint64_t(sec.flags) & isd.withFlags) == isd.withFlags &&
         (sec.flags & isd.withoutFlags) == 0 && isd.matchesFile(*sec.file) &&
         !pat.excludesFile(*sec.file);
}

namespace {
// The section patterns of the input descriptions, indexed by literal prefix.
struct SectionMatcher {
  struct Pattern {
    const SectionPattern *pat;
    const InputSectionDescription *isd;
    // The patterns of a description whose matches keep their input order:
    // one SORT pattern, or a maximal run of patterns without SORT.
    uint32_t unit;
  };
  struct Glob {
    uint32_t pat;
    // Null if the prefix is the whole test.
    const SingleStringMatcher *m;
  };
  SmallVector<Pattern, 0> pats;
  // Per unit: its SORT pattern, or null.
  SmallVector<const SectionPattern *, 0> units;
  DenseMap<const InputSectionDescription *, std::pair<uint32_t, uint32_t>>
      unitRange;
  // The globs by literal prefix (a literal name is its own), sorted; the
  // globs of prefixes[i] are globs[begin, end).
  struct Prefix {
    StringRef str;
    // The longest proper prefix that is also in the list, or -1.
    int32_t parent;
    uint32_t begin, end;
  };
  SmallVector<std::pair<StringRef, Glob>, 0> prefixed;
  SmallVector<Prefix, 0> prefixes;
  SmallVector<Glob, 0> globs;
  // The globs without a literal prefix.
  SmallVector<Glob, 0> always;

  void add(const InputSectionDescription *isd) {
    uint32_t first = units.size();
    bool open = false;
    for (const SectionPattern &pat : isd->sectionPatterns) {
      bool sorted = pat.sortOuter != SortSectionPolicy::Default;
      if (sorted || !open)
        units.push_back(sorted ? &pat : nullptr);
      open = !sorted;
      uint32_t p = pats.size();
      pats.push_back({&pat, isd, uint32_t(units.size() - 1)});
      for (const SingleStringMatcher &m : pat.sectionPat.getPatterns()) {
        StringRef prefix = m.prefix();
        if (prefix.empty()) {
          always.push_back({p, m.isTrivialMatchAll() ? nullptr : &m});
          continue;
        }
        prefixed.push_back({prefix, {p, m.isPrefixOnly() ? nullptr : &m}});
      }
    }
    unitRange[isd] = {first, units.size()};
  }

  void finish() {
    std::stable_sort(prefixed.begin(), prefixed.end(),
                     [](auto &a, auto &b) { return a.first < b.first; });
    SmallVector<int32_t, 0> stack;
    for (auto &[str, glob] : prefixed) {
      if (prefixes.empty() || prefixes.back().str != str) {
        while (!stack.empty() && !str.starts_with(prefixes[stack.back()].str))
          stack.pop_back();
        prefixes.push_back({str, stack.empty() ? -1 : stack.back(),
                            uint32_t(globs.size()), 0});
        stack.push_back(prefixes.size() - 1);
      }
      globs.push_back(glob);
      prefixes.back().end = globs.size();
    }
  }

  // The first pattern of every description that takes the section.
  void matchAll(const InputSection &sec, SmallVector<uint32_t, 0> &out) const {
    StringRef name = sec.name();
    out.clear();
    auto consider = [&](const Glob &g) {
      if ((!g.m || g.m->match(name)) &&
          accepts(*pats[g.pat].isd, *pats[g.pat].pat, sec))
        out.push_back(g.pat);
    };
    // The largest prefix not above the name: the prefixes of the name in the
    // list are that one and its ancestors.
    auto it = std::partition_point(
        prefixes.begin(), prefixes.end(),
        [&](const Prefix &pre) { return pre.str <= name; });
    for (int32_t i = int32_t(it - prefixes.begin()) - 1; i >= 0;
         i = prefixes[i].parent)
      if (name.starts_with(prefixes[i].str))
        for (uint32_t j = prefixes[i].begin; j != prefixes[i].end; ++j)
          consider(globs[j]);
    for (const Glob &g : always)
      consider(g);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end(),
                          [&](uint32_t a, uint32_t b) {
                            return pats[a].isd == pats[b].isd;
                          }),
              out.end());
  }
};
} // namespace

// lld's computeInputSections for one section.
static bool takes(const InputSectionDescription &isd, const InputSection &sec) {
  for (const SectionPattern &p : isd.sectionPatterns)
    if (p.sectionPat.match(sec.name()) && accepts(isd, p, sec))
      return true;
  return false;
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

void LinkerScript::processSectionCommands() {
  bool hasDescs = !overwriteSections.empty();
  for (SectionCommand *cmd : sectionCommands)
    hasDescs |= !isa<SymbolAssignment>(cmd);
  if (!hasDescs) {
    for (SectionCommand *cmd : sectionCommands)
      ctx.sectionCommands.push_back({nullptr, cast<SymbolAssignment>(cmd)});
    return;
  }

  const bool multi = ctx.arg.enableNonContiguousRegions;
  if (multi && !overwriteSections.empty())
    ErrAlways(ctx) << "OVERWRITE_SECTIONS cannot be used with "
                      "--enable-non-contiguous-regions";

  SectionMatcher m;
  auto addDesc = [&](OutputSectionDesc *osd) {
    getOutputSection(*osd);
    bool hasClassRef = false;
    for (SectionCommand *sub : osd->commands)
      if (auto *isd = dyn_cast<InputSectionDescription>(sub)) {
        hasClassRef |= !isd->classRef.empty();
        if (isd->classRef.empty())
          m.add(isd);
      }
    if (hasClassRef && osd->name != "/DISCARD/" &&
        osd->constraint != ConstraintKind::NoConstraint)
      ErrAlways(ctx) << "ONLY_IF_RO and ONLY_IF_RW with CLASS"
                        " is not supported yet";
  };
  for (OutputSectionDesc *osd : overwriteSections)
    addDesc(osd);
  for (SectionCommand *cmd : sectionCommands) {
    if (auto *osd = dyn_cast<OutputSectionDesc>(cmd))
      addDesc(osd);
    else if (auto *scd = dyn_cast<SectionClassDesc>(cmd))
      for (InputSectionDescription *isd : scd->sc.commands)
        m.add(isd);
  }
  m.finish();

  // Per block of sources and unit, in input order: the sections that the
  // unit's description takes by name, file and flags with a pattern of the
  // unit first.
  InputSources sources(ctx);
  const bool stripDebug = ctx.arg.strip != StripPolicy::None;
  const size_t numSources = sources.size();
  const size_t numUnits = m.units.size();
  const size_t numBlocks = std::min<size_t>(numSources, 256);
  SmallVector<SmallVector<InputSection *, 0>, 0> found(numBlocks * numUnits);
  parallelFor(ctx, 0, numBlocks, [&](size_t block) {
    SmallVector<uint32_t, 0> all;
    auto *out = found.data() + block * numUnits;
    for (size_t source = block * numSources / numBlocks,
                e = (block + 1) * numSources / numBlocks;
         source != e; ++source)
      sources.forEach(source, [&](InputSection *sec, uint32_t) {
        // For --emit-relocs we have to ignore entries like
        //   .rela.dyn : { *(.rela.data) }
        // which are common because they are in the default bfd script.
        if (!sec->isLive() || sec->parent ||
            (isStaticRelSecType(sec->type) && sec->getRelocatedSection()))
          return;
        // --strip-debug and --strip-all drop the debug sections.
        if (LLVM_UNLIKELY(stripDebug) && isDebugSection(*sec))
          return;
        m.matchAll(*sec, all);
        for (uint32_t p : all)
          out[m.pats[p].unit].push_back(sec);
      });
  });

  // The placeholder parents of the sections of each class definition.
  DenseSet<const OutputSection *> classParents;
  auto appendSpill = [&](InputSection *sec, InputSectionDescription &isd) {
    auto *pss = make<PotentialSpillSection>(*sec, isd);
    auto [it, inserted] =
        potentialSpillLists.try_emplace(sec, PotentialSpillList{pss, pss});
    if (!inserted)
      it->second.tail = it->second.tail->next = pss;
    return pss;
  };
  SmallVector<InputSection *, 0> ret;
  auto toArena = [&] {
    InputSection **secs = allocN<InputSection *>(ret.size());
    std::copy(ret.begin(), ret.end(), secs);
    return MutableArrayRef<InputSection *>(secs, ret.size());
  };

  // lld's computeInputSections for a description with patterns, which also
  // sets the parents. Sections that another description placed are potential
  // spills with `multi`; a class definition keeps them where they are.
  auto computeInputSections = [&](InputSectionDescription &isd,
                                  OutputSection *parent, bool discard,
                                  bool isClass) {
    ret.clear();
    auto [first, last] = m.unitRange.lookup(&isd);
    for (uint32_t u = first; u != last; ++u) {
      size_t start = ret.size();
      for (size_t block = 0; block != numBlocks; ++block)
        for (InputSection *sec : found[block * numUnits + u]) {
          if (!sec->isLive())
            continue;
          if (sec->parent) {
            // Disallow spilling into /DISCARD/.
            if (!multi || discard)
              continue;
            // Class definitions cannot contain spills, nor can a class
            // definition generate a spill in a subsequent match.
            if (!isClass && !classParents.count(sec->parent))
              sec = appendSpill(sec, isd);
          }
          if (!isClass || !sec->parent)
            sec->parent = parent;
          ret.push_back(sec);
        }
      // Matched sections are ordered by radix sort with the keys being
      // (SORT*, --sort-section, input order), where SORT* (if present) is
      // most significant; the others by (--sort-section, input order).
      MutableArrayRef<InputSection *> run(ret.data() + start,
                                          ret.size() - start);
      if (const SectionPattern *pat = m.units[u])
        sortInputSections(ctx, run, pat->sortOuter, pat->sortInner);
      else
        sortInputSections(ctx, run, ctx.arg.sortSection,
                          SortSectionPolicy::None);
    }
    return toArena();
  };

  // lld's computeInputSections for a CLASS reference: the sections of the
  // class with the reference's flags.
  auto resolveClassRef = [&](InputSectionDescription &isd,
                             const OutputSectionDesc &osd, bool discard) {
    SectionClassDesc *scd = sectionClasses.lookup(isd.classRef);
    if (!scd) {
      Err(ctx) << "undefined section class '" << isd.classRef << "'";
      return MutableArrayRef<InputSection *>();
    }
    if (!scd->sc.assigned) {
      Err(ctx) << "section class '" << isd.classRef << "' referenced by '"
               << osd.name << "' before class definition";
      return MutableArrayRef<InputSection *>();
    }
    ret.clear();
    for (InputSectionDescription *def : scd->sc.commands)
      for (InputSection *sec : def->sections) {
        if ((uint64_t(sec->flags) & isd.withFlags) != isd.withFlags ||
            (sec->flags & isd.withoutFlags) != 0)
          continue;
        bool isSpill = sec->parent && !classParents.count(sec->parent);
        if (!sec->parent || (isSpill && discard)) {
          Err(ctx) << "section '" << sec->name()
                   << "' cannot spill from/to /DISCARD/";
          continue;
        }
        // The section has its place: this is where it may spill to.
        ret.push_back(isSpill ? appendSpill(sec, isd) : sec);
      }
    return toArena();
  };

  // lld's discard. The section's entry in its file becomes the sentinel,
  // which makes its local symbols undefined. lld's finalizeInputSections
  // gives a dependent section that an earlier description placed its parent
  // back.
  auto discard = [&](auto &self, InputSection &s,
                     const OutputSection *osec) -> void {
    if (&s == ctx.in.shStrTab)
      ErrAlways(ctx) << "discarding .shstrtab section is not allowed";
    OutputSection *parent = s.parent;
    s.markDead();
    s.parent = nullptr;
    if (s.shndx)
      s.file->dropSection(s.shndx, ctx.discardedSec);
    if (parent && parent != osec) {
      s.parent = parent;
      deadPlaced.push_back(&s);
    }
    for (InputSection *d : s.dependentSections())
      if (d->isLive())
        self(self, *d, osec);
  };

  // lld's `process`. Returns false for /DISCARD/ and for an unmet
  // constraint: the description stays in the list without commands.
  auto process = [&](OutputSectionDesc &osd) {
    OutputSection *osec = osd.osec;
    const bool isDiscard = osd.name == "/DISCARD/";
    for (SectionCommand *sub : osd.commands)
      if (auto *isd = dyn_cast<InputSectionDescription>(sub)) {
        if (isd->classRef.empty()) {
          isd->sections = computeInputSections(*isd, osec, isDiscard, false);
          continue;
        }
        isd->sections = resolveClassRef(*isd, osd, isDiscard);
        for (InputSection *s : isd->sections)
          s->parent = osec;
      }
    auto forEachSection = [&](auto fn) {
      for (SectionCommand *sub : osd.commands)
        if (auto *isd = dyn_cast<InputSectionDescription>(sub))
          for (InputSection *s : isd->sections)
            fn(s);
    };

    if (isDiscard) {
      forEachSection([&](InputSection *s) { discard(discard, *s, osec); });
      // lld's discardSynthetic: while the synthetic .ARM.exidx lives, the
      // description also takes the .ARM.exidx input sections it matches.
      if (ARMExidxSyntheticSection *ex = ctx.in.armExidx; ex && ex->isLive())
        for (SectionCommand *sub : osd.commands)
          if (auto *isd = dyn_cast<InputSectionDescription>(sub);
              isd && isd->classRef.empty())
            for (InputSection *sec : ex->exidxSections)
              if (sec->isLive() && !sec->parent && takes(*isd, *sec))
                discard(discard, *sec, osec);
      return false;
    }

    // This is for ONLY_IF_RO and ONLY_IF_RW. An output section directive
    // ".foo : ONLY_IF_R[OW] { ... }" is handled only if all member input
    // sections satisfy a given constraint. If not, a directive is handled
    // as if it wasn't present from the beginning.
    if (osd.constraint != ConstraintKind::NoConstraint) {
      bool isRW = false;
      forEachSection([&](InputSection *s) { isRW |= s->flags & SHF_WRITE; });
      if (isRW != (osd.constraint == ConstraintKind::ReadWrite)) {
        forEachSection([](InputSection *s) { s->parent = nullptr; });
        return false;
      }
    }

    // Handle subalign (e.g. ".foo : SUBALIGN(32) { ... }"). If subalign
    // is given, input sections are aligned to that value, whether the
    // given value is larger or smaller than the original section alignment.
    uint32_t subalign =
        osd.subalignExpr ? eval(osd.subalignExpr).getValue() : 0;
    for (SectionCommand *sub : osd.commands) {
      LayoutCommand &lc = osec->commands.emplace_back();
      lc.ast = sub;
      if (auto *isd = dyn_cast<InputSectionDescription>(sub)) {
        lc.sections = isd->sections;
        if (osd.subalignExpr)
          for (InputSection *s : isd->sections)
            s->setAddralign(subalign);
      }
    }
    return true;
  };

  // Process OVERWRITE_SECTIONS first so that it can overwrite the main script
  // or orphans.
  DenseMap<StringRef, OutputSectionDesc *> map;
  SmallVector<OutputSection *, 0> overwrites;
  for (OutputSectionDesc *osd : overwriteSections) {
    if (!process(*osd))
      continue;
    overwrites.push_back(osd->osec);
    if (!map.try_emplace(osd->name, osd).second)
      Warn(ctx) << "OVERWRITE_SECTIONS specifies duplicate " << osd->name;
  }
  // lld walks a DenseMap keyed by the class name for the unreferenced check.
  DenseMap<StringRef, std::pair<SectionClassDesc *, OutputSection *>> classes;
  uint32_t index = 0;
  for (SectionCommand *cmd : sectionCommands) {
    if (auto *assign = dyn_cast<SymbolAssignment>(cmd)) {
      ctx.sectionCommands.push_back({nullptr, assign});
    } else if (auto *osd = dyn_cast<OutputSectionDesc>(cmd)) {
      if (OutputSectionDesc *overwrite = map.lookup(osd->name)) {
        Log(ctx) << overwrite->location << " overwrites " << osd->name;
        overwrite->osec->sectionIndex = index++;
        ctx.sectionCommands.push_back({overwrite->osec, nullptr});
      } else {
        if (process(*osd))
          osd->osec->sectionIndex = index++;
        ctx.sectionCommands.push_back({osd->osec, nullptr});
      }
    } else {
      auto *scd = cast<SectionClassDesc>(cmd);
      auto *placeholder = make<OutputSection>(ctx, scd->sc.name, 0, 0);
      classParents.insert(placeholder);
      classes.try_emplace(scd->sc.name, scd, placeholder);
      for (InputSectionDescription *isd : scd->sc.commands) {
        // A section class containing a section with different parent isn't
        // necessarily an error due to --enable-non-contiguous-regions.
        isd->sections = computeInputSections(*isd, placeholder, false, true);
      }
      scd->sc.assigned = true;
    }
  }

  // Per source and section index: whether a description placed the section.
  claims.resize(numSources);
  parallelFor(ctx, 0, numSources, [&](size_t source) {
    size_t n = sources.numIndices(source);
    uint8_t *claimed = claims[source] = allocN<uint8_t>(n);
    memset(claimed, 0, n);
    sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
      claimed[idx] = sec->parent != nullptr;
    });
  });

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
  for (OutputSection *osec : overwrites)
    if (osec->sectionIndex == UINT32_MAX)
      ctx.sectionCommands.push_back({osec, nullptr});

  // Input sections cannot have a section class parent past this point; they
  // must have been assigned to an output section.
  for (auto [_, c] : classes) {
    auto [scd, placeholder] = c;
    for (InputSectionDescription *isd : scd->sc.commands)
      for (InputSection *sec : isd->sections)
        if (sec->parent == placeholder) {
          Err(ctx) << "section class '" << scd->sc.name << "' is unreferenced";
          goto nextClass;
        }
  nextClass:;
  }
}
