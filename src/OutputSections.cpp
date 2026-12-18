//===- OutputSections.cpp - port of lld/ELF/OutputSections.cpp ------------===//

// Also the orphan placement of lld's LinkerScript.cpp: without SECTIONS every
// section is an orphan, and scripts reuse the same command model.

#include "OutputSections.h"
#include "InputFiles.h"
#include "InputSources.h"
#include "Relocatable.h"
#include "Relocations.h"
#include "Support/Hash.h"
#include "Support/Parallel.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "Thunks.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

template <class E>
void OutputSection::writeHeaderTo(typename E::Shdr *shdr) const {
  shdr->sh_entsize = entsize;
  shdr->sh_addralign = addralign;
  shdr->sh_type = type;
  shdr->sh_offset = offset;
  shdr->sh_flags = flags;
  shdr->sh_info = info;
  shdr->sh_link = link;
  shdr->sh_addr = addr;
  shdr->sh_size = size();
  shdr->sh_name = shName;
}
template void OutputSection::writeHeaderTo<ELF32LE>(ELF32LE::Shdr *) const;
template void OutputSection::writeHeaderTo<ELF32BE>(ELF32BE::Shdr *) const;
template void OutputSection::writeHeaderTo<ELF64LE>(ELF64LE::Shdr *) const;
template void OutputSection::writeHeaderTo<ELF64BE>(ELF64BE::Shdr *) const;

void PhdrEntry::add(OutputSection *sec) {
  lastSec = sec;
  if (!firstSec)
    firstSec = sec;
  p_align = std::max(p_align, sec->addralign);
  if (p_type == PT_LOAD)
    sec->ptLoad = this;
}

uint64_t elf::getHeaderSize(Ctx &ctx) {
  if (ctx.arg.oFormatBinary)
    return 0;
  return ctx.out.elfHeader->size() + ctx.out.programHeaders->size();
}

// We allow sections of types listed below to merged into a
// single progbits section. This is typically done by linker
// scripts. Merging nobits and progbits will force disk space
// to be allocated for nobits sections. Other ones don't require
// any special treatment on top of progbits, so there doesn't
// seem to be a harm in merging them.
static bool canMergeToProgbits(Ctx &ctx, unsigned type) {
  return type == SHT_NOBITS || type == SHT_PROGBITS || type == SHT_INIT_ARRAY ||
         type == SHT_PREINIT_ARRAY || type == SHT_FINI_ARRAY ||
         type == SHT_NOTE ||
         (type == SHT_X86_64_UNWIND && ctx.arg.emachine == EM_X86_64) ||
         type == SHT_LLVM_CFI_JUMP_TABLE;
}

// SHF_AARCH64_PURECODE (= SHF_ARM_PURECODE) is kept only if every input
// section has it.
static uint64_t getPurecodeMask(Ctx &ctx) {
  return ctx.arg.emachine == EM_AARCH64 || ctx.arg.emachine == EM_ARM
             ? SHF_AARCH64_PURECODE
             : 0;
}

// Update fields (type, flags, alignment, etc) according to the InputSection
// isec. Also check whether the InputSection flags and type are consistent with
// other InputSections.
void OutputSection::commitSection(InputSection *isec) {
  if (LLVM_UNLIKELY(type != isec->type)) {
    if (!hasInputSections && !typeIsSet) {
      type = isec->type;
    } else if (isStaticRelSecType(type) && isStaticRelSecType(isec->type) &&
               (type == SHT_CREL) != (isec->type == SHT_CREL)) {
      // Combine mixed SHT_REL[A] and SHT_CREL to SHT_CREL. As in lld, a
      // section named .rel* keeps its name.
      type = SHT_CREL;
      if (name.starts_with(".rela"))
        name = ctx.saver.save(".crel" + name.substr(5).str());
    } else {
      if (typeIsSet || !canMergeToProgbits(ctx, type) ||
          !canMergeToProgbits(ctx, isec->type)) {
        // The (NOLOAD) changes the section type to SHT_NOBITS, the intention is
        // that the contents at that address is provided by some other means.
        // Other types get an error.
        if (type != SHT_NOBITS) {
          Err(ctx) << "section type mismatch for " << isec->name() << "\n>>> "
                   << isec << ": "
                   << getELFSectionTypeName(ctx.arg.emachine, isec->type)
                   << "\n>>> output section " << name << ": "
                   << getELFSectionTypeName(ctx.arg.emachine, type);
        }
      }
      if (!typeIsSet)
        type = SHT_PROGBITS;
    }
  }
  uint64_t isecFlags = isec->flags | isec->getFlagsAbove31();
  if (!hasInputSections) {
    // If IS is the first section to be added to this section,
    // initialize type, entsize and flags from isec.
    hasInputSections = true;
    entsize = isec->entsize;
    flags = isecFlags;
  } else {
    // Otherwise, check if new type or flags are compatible with existing ones.
    if ((flags ^ isecFlags) & SHF_TLS)
      ErrAlways(ctx) << "incompatible section flags for " << name << "\n>>> "
                     << isec << ": 0x" << utohexstr(isecFlags, true)
                     << "\n>>> output section " << name << ": 0x"
                     << utohexstr(flags, true);
  }

  isec->parent = this;
  uint64_t andMask = getPurecodeMask(ctx);
  flags = (flags & isecFlags & andMask) | ((flags | isecFlags) & ~andMask);
  if (nonAlloc)
    flags &= ~(uint64_t)SHF_ALLOC;

  addralign = std::max(addralign, isec->addralign());

  // If this section contains a table of fixed-size entries, sh_entsize
  // holds the element size. If it contains elements of different size we
  // set sh_entsize to 0.
  if (entsize != isec->entsize)
    entsize = 0;
}

// Replaces the live mergeable inputs by MergeSyntheticSections, each at the
// place of its first member, and derives the section header from the inputs.
void OutputSection::finalizeInputSections() {
  bool hasMerge = false;
  for (InputRun *run : runs)
    hasMerge |= run->hasMerge;

  // Only the orphan command and nothing mergeable: a uniform run folds as
  // one section, which is what commitSection would do to each of its members.
  if (commands.size() == 1 && !commands[0].ast && !hasMerge) {
    MutableArrayRef<InputSection *> secs = commands[0].sections;
    for (InputRun *run : runs) {
      if (!typeIsSet && run->uniform &&
          (!hasInputSections ||
           (type == run->type && !((flags ^ run->flags) & SHF_TLS)))) {
        // As commitSection: SHF_AARCH64_PURECODE is ANDed, the rest ORed.
        uint64_t runFlags = run->flags | run->orFlags;
        uint64_t andMask = getPurecodeMask(ctx);
        if (!hasInputSections) {
          hasInputSections = true;
          type = run->type;
          entsize = run->entsize;
          flags |= runFlags & andMask;
        } else if (entsize != run->entsize) {
          entsize = 0;
        }
        flags = (flags & runFlags & andMask) | ((flags | runFlags) & ~andMask);
        addralign = std::max(addralign, uint32_t(1) << run->p2align);
      } else {
        for (InputSection *s : secs.slice(run->start, run->count))
          commitSection(s);
      }
    }
    return;
  }

  // One walk over the sections: each is read once, a cache miss.
  ArenaVec<MergeSyntheticSection *> merged;
  ArenaVec<ArenaVec<MergeInputSection *>> members;
  auto findSyn = [&](MergeInputSection *ms) -> uint32_t {
    // The name is not part of the key. SHF_STRINGS sections with different
    // alignments are not merged.
    for (uint32_t i = 0; i != merged.size; ++i) {
      MergeSyntheticSection *sec = merged[i];
      if (sec->flags == ms->flags && sec->entsize == ms->entsize &&
          (sec->p2align == ms->p2align || !(sec->flags & SHF_STRINGS)))
        return i;
    }
    return merged.size;
  };
  for (LayoutCommand &cmd : commands) {
    if (!cmd.isInput())
      continue;
    const uint32_t firstNew = merged.size;
    size_t n = 0;
    for (InputSection *s : cmd.sections) {
      if (s->kind != InputSection::Merge) {
        cmd.sections[n++] = s;
        commitSection(s);
        continue;
      }
      if (!s->isLive())
        continue;
      auto *ms = asMerge(s);
      uint32_t i = findSyn(ms);
      if (i == merged.size) {
        // The merged section takes the place of its first member.
        auto *syn = make<MergeSyntheticSection>(ctx, ms->nameData, ms->type,
                                                ms->flags, ms->addralign());
        syn->entsize = ms->entsize;
        syn->parent = this;
        merged.push_back(syn);
        members.push_back({});
        cmd.sections[n++] = syn;
        commitSection(syn);
      }
      MergeSyntheticSection *syn = merged[i];
      ms->mergedSec = syn;
      members[i].push_back(ms);
      syn->numPieces += ms->numPieces;
      syn->p2align = std::max(syn->p2align, ms->p2align);
    }
    cmd.sections = cmd.sections.slice(0, n);
    // lld commits a merged section after the command that begins it: with
    // the alignment of its members so far, where commitSection above saw
    // that of the first.
    for (uint32_t i = firstNew; i != merged.size; ++i)
      addralign = std::max(addralign, merged[i]->addralign());
  }
  for (uint32_t i = 0; i != merged.size; ++i)
    merged[i]->sections = {members[i].data, members[i].size};
  mergeSections = {merged.data, merged.size};
}

// Merges the strings of every MergeSyntheticSection: per section and shard,
// in the order of the pieces, which decides the offsets.
static void mergeSections(Ctx &ctx) {
  SmallVector<MergeSyntheticSection *, 0> all;
  for (Command &cmd : ctx.sectionCommands)
    if (cmd.osec)
      for (MergeSyntheticSection *ms : cmd.osec->mergeSections)
        all.push_back(ms);
  if (all.empty())
    return;

  // A section with few pieces is one task; a large one is partitioned by
  // shard with parallel loops of its own.
  constexpr uint64_t largeSection = 1 << 16;
  parallelForEach(ctx, all, [](MergeSyntheticSection *ms) {
    if (ms->numPieces < largeSection)
      ms->addPieces();
  });
  for (MergeSyntheticSection *ms : all)
    if (ms->numPieces >= largeSection)
      ms->addPiecesInWaves();
  // Tail merging a large section has parallel loops of its own, too.
  parallelForEach(ctx, all, [](MergeSyntheticSection *ms) {
    if (!ms->tail || ms->numPieces < largeSection)
      ms->finalizeShards();
  });
  for (MergeSyntheticSection *ms : all)
    if (ms->tail && ms->numPieces >= largeSection)
      ms->finalizeShards();
  for (MergeSyntheticSection *ms : all)
    parallelFor(
        ctx, 0, ms->sections.size(),
        [&](size_t i) { ms->fixPieceOffsets(*ms->sections[i]); }, 64);
}

void elf::finalizeInputSections(Ctx &ctx) {
  parallelForDiags(ctx, 0, ctx.sectionCommands.size(), [&](size_t i) {
    if (OutputSection *os = ctx.sectionCommands[i].osec)
      os->finalizeInputSections();
  });
  if (!ctx.script->potentialSpillLists.empty())
    ctx.script->inheritSpillLists();
  mergeSections(ctx);
}

static bool isSectionPrefix(StringRef prefix, StringRef name) {
  return name.consume_front(prefix) && (name.empty() || name[0] == '.');
}

OutputSection *elf::getOutputSection(Ctx &ctx, const InputSection *s) {
  return s->kind == InputSection::EHFrame ? ctx.in.ehFrame->parent : s->parent;
}

// getOutputSectionName for a link without -r and --emit-relocs.
static StringRef getPlainOutputSectionName(Ctx &ctx, const InputSection *s,
                                           unsigned &slot);

StringRef elf::getOutputSectionName(Ctx &ctx, const InputSection *s) {
  // This is for --emit-relocs and -r. If .text.foo is emitted as .text.bar, we
  // want to emit .rela.text.foo as .rela.text.bar for consistency.
  if (LLVM_UNLIKELY(ctx.arg.copyRelocs)) {
    if (InputSection *rel = s->getRelocatedSection()) {
      OutputSection *out = getOutputSection(ctx, rel);
      if (!out)
        return s->name();
      const char *prefix = s->type == SHT_CREL   ? ".crel"
                           : s->type == SHT_RELA ? ".rela"
                                                 : ".rel";
      return ctx.saver.save(prefix + out->name.str());
    }
    if (ctx.arg.relocatable)
      return s->name();
  }
  unsigned slot;
  return getPlainOutputSectionName(ctx, s, slot);
}

// slot: 1 + the index of the returned name among the common plain names, or
// 0 for any other name.
static StringRef getPlainOutputSectionName(Ctx &ctx, const InputSection *s,
                                           unsigned &slot) {
  StringRef name = s->name();
  slot = 0;
  // A BssSection created for a common symbol is identified as "COMMON" in
  // linker scripts. It should go to .bss section.
  if (name == "COMMON")
    return ".bss";

  if (ctx.script->hasSectionsCommand)
    return name;

  // When no SECTIONS is specified, emulate GNU ld's internal linker scripts
  // by grouping sections with certain prefixes.

  // GNU ld places text sections with prefix ".text.hot.", ".text.unknown.",
  // ".text.unlikely.", ".text.startup." or ".text.exit." before others.
  // We provide an option -z keep-text-section-prefix to group such sections
  // into separate output sections.
  if (isSectionPrefix(".text", name)) {
    if (ctx.arg.zKeepTextSectionPrefix)
      for (StringRef v : {".text.hot", ".text.unknown", ".text.unlikely",
                          ".text.startup", ".text.exit", ".text.split"})
        if (isSectionPrefix(v.substr(5), name.substr(5)))
          return v;
    slot = 1;
    return ".text";
  }
  if (isSectionPrefix(".ltext", name)) {
    if (ctx.arg.zKeepTextSectionPrefix)
      for (StringRef v : {".ltext.hot", ".ltext.unknown", ".ltext.unlikely",
                          ".ltext.startup", ".ltext.exit", ".ltext.split"})
        if (isSectionPrefix(v.substr(6), name.substr(6)))
          return v;
    return ".ltext";
  }

  static constexpr StringRef dataSectionPrefixes[] = {
      ".data.rel.ro", ".data", ".rodata", ".bss.rel.ro", ".bss",
  };

  // If keep-data-section-prefix is enabled, map hot-prefixed data sections
  // to a .hot variant in the output and unlikely-prefixed ones to a
  // .unlikely variant.
  if (ctx.arg.zKeepDataSectionPrefix)
    for (size_t index = 0; index != std::size(dataSectionPrefixes); ++index) {
      StringRef v = dataSectionPrefixes[index];
      StringRef secName = name;
      // If v is the prefix, trim it from secName. Otherwise just continue to
      // try the next prefix.
      if (!secName.consume_front(v))
        continue;

      // The trailing dot of `.hot.` and `.unlikely.` tells a hotness suffix
      // from a variable name.
      if (secName.starts_with(".hot."))
        return name.substr(0, v.size() + 4);
      if (secName.starts_with(".unlikely."))
        return name.substr(0, v.size() + 9);
      if (index == 2) {
        // Place input .rodata.str<N>.hot. or .rodata.cst<N>.hot. into the
        // .rodata.hot section.
        if (name.ends_with(".hot."))
          return ".rodata.hot";
        if (name.ends_with(".unlikely."))
          return ".rodata.unlikely";
      }
    }

  static constexpr StringRef prefixes[] = {
      ".data.rel.ro", ".data",       ".rodata",
      ".bss.rel.ro",  ".bss",        ".ldata",
      ".lrodata",     ".lbss",       ".gcc_except_table",
      ".init_array",  ".fini_array", ".tbss",
      ".tdata",       ".ARM.exidx",  ".ARM.extab",
      ".ctors",       ".dtors",      ".sbss",
      ".sdata",       ".srodata",    ".gnu.build.attributes"};
  for (size_t i = 0; i != std::size(prefixes); ++i)
    if (isSectionPrefix(prefixes[i], name)) {
      slot = 2 + i;
      return prefixes[i];
    }

  return name;
}

namespace {
// Lock-free open-addressing table from name to output section; creates the
// section on a miss. Sized for one name per input section, so never full.
struct OutputSectionTable {
  Ctx &ctx;
  std::atomic<OutputSection *> *slots;
  size_t mask;
  std::atomic<OutputSection *> created{nullptr};

  OutputSectionTable(Ctx &ctx, size_t numSections) : ctx(ctx) {
    size_t n = bit_ceil(numSections * 2 + 16);
    slots = static_cast<std::atomic<OutputSection *> *>(
        mmapAnon(n * sizeof(*slots)));
    if (!slots)
      Fatal(ctx) << "cannot allocate the output section table";
    mask = n - 1;
  }

  void initPerThread(OutputSection *os) {
    size_t n = ctx.pool.threadCount();
    os->perThread = allocN<OutputSection::PerThread>(n);
    for (size_t j = 0; j != n; ++j)
      new (&os->perThread[j]) OutputSection::PerThread;
  }

  // Serial: a script's output section takes the orphans of its name, unless
  // an earlier one has the name (lld's findByName). Returns true if it does.
  bool seed(OutputSection *os) {
    for (size_t i = xxh3_64bits(os->name) & mask;; i = (i + 1) & mask) {
      OutputSection *cur = slots[i].load(std::memory_order_relaxed);
      if (!cur) {
        initPerThread(os);
        slots[i].store(os, std::memory_order_relaxed);
        return true;
      }
      if (cur->name == os->name)
        return false;
    }
  }

  OutputSection *get(StringRef name, OutputSection *&spare) {
    for (size_t i = xxh3_64bits(name) & mask;; i = (i + 1) & mask) {
      OutputSection *os = slots[i].load(std::memory_order_acquire);
      if (!os) {
        if (!spare) {
          spare = make<OutputSection>(ctx, name, 0, 0);
          initPerThread(spare);
        }
        spare->name = name;
        if (slots[i].compare_exchange_strong(os, spare,
                                             std::memory_order_acq_rel)) {
          os = spare;
          spare = nullptr;
          OutputSection *head = created.load(std::memory_order_relaxed);
          do
            os->nextCreated.store(head, std::memory_order_relaxed);
          while (!created.compare_exchange_weak(head, os,
                                                std::memory_order_release));
          return os;
        }
      }
      if (os->name == name)
        return os;
    }
  }
};
} // namespace

// Inserts the orphan output sections `v` into ctx.sectionCommands.
static void addOrphanCommands(Ctx &ctx, ArrayRef<OutputSection *> v) {
  // Without a SECTIONS command the orphans precede the other commands, so
  // that a script can refer to them.
  SmallVector<Command, 0> cmds;
  cmds.reserve(v.size() + ctx.sectionCommands.size());
  for (OutputSection *os : v)
    cmds.push_back({os, nullptr});
  if (ctx.script->hasSectionsCommand)
    cmds.insert(cmds.begin(), ctx.sectionCommands.begin(),
                ctx.sectionCommands.end());
  else
    cmds.insert(cmds.end(), ctx.sectionCommands.begin(),
                ctx.sectionCommands.end());
  ctx.sectionCommands = std::move(cmds);
}

// lld's combineEhSections gives the synthetic .eh_frame the dependent
// sections of its inputs: they die with it (/DISCARD/).
static void discardEhDependents(Ctx &ctx) {
  if (!ctx.in.ehFrame->isLive())
    for (ObjFile *f : ctx.objectFiles)
      for (EhInputSection *eh : f->ehSections)
        for (InputSection *d : eh->dependentSections())
          d->markDead();
}

// Where lld places the synthetic .eh_frame under --emit-relocs: at the first
// relocation section of an input .eh_frame, even a dead one (--gc-sections).
// {source, section index}; source SIZE_MAX if there is none.
static std::pair<size_t, uint32_t> findFirstEhRelSection(Ctx &ctx) {
  for (size_t i = 0, e = ctx.objectFiles.size(); i != e; ++i) {
    uint32_t idx = 0;
    for (EhInputSection *eh : ctx.objectFiles[i]->ehSections)
      if (eh->relSecIdx && (!idx || eh->relSecIdx < idx))
        idx = eh->relSecIdx;
    if (idx)
      return {i + 1, idx};
  }
  return {SIZE_MAX, 0};
}

// lld's serial loop, for -r, --emit-relocs and --unique: a relocation section
// is placed by the output section of the section it applies to.
static void addOrphanSectionsSerial(Ctx &ctx) {
  InputSources sources(ctx);
  LinkerScript &script = *ctx.script;
  const bool relocatable = ctx.arg.relocatable;
  const bool stripDebug = ctx.arg.strip != StripPolicy::None;
  DenseMap<CachedHashStringRef, SmallVector<OutputSection *, 1>> map;
  SmallVector<OutputSection *, 0> v;
  // Every placed section, in the order lld records them.
  SmallVector<InputSection *, 0> placed;

  // One run per output section; it is not uniform, so that every section
  // goes through commitSection.
  auto addRun = [](OutputSection *os) {
    auto **runs = allocN<InputRun *>(1);
    runs[0] = make<InputRun>(InputRun{.next = nullptr, .uniform = false});
    os->runs = {runs, 1};
  };
  // lld's findByName: the first of a script's output sections with a name
  // takes the orphans of that name.
  DenseMap<CachedHashStringRef, OutputSection *> scriptSecs;
  for (Command &cmd : ctx.sectionCommands)
    if (cmd.osec &&
        scriptSecs.try_emplace(CachedHashStringRef(cmd.osec->name), cmd.osec)
            .second)
      addRun(cmd.osec);

  auto createSection = [&](StringRef name) {
    auto *os = make<OutputSection>(ctx, name, 0, 0);
    addRun(os);
    if (script.active)
      script.adoptOrphan(os);
    v.push_back(os);
    return os;
  };
  auto linkOrderOut = [&](const InputSection *s) -> OutputSection * {
    if (!(s->flags & SHF_LINK_ORDER))
      return nullptr;
    InputSection *dep = s->getLinkOrderDep();
    return dep ? getOutputSection(ctx, dep) : nullptr;
  };
  // lld's addInputSec: the output section `isec` joins, or a new one.
  auto addInputSec = [&](InputSection *isec) {
    // The relocation sections of the input sections of one output section
    // are combined, whatever their names. A group member stays alone.
    OutputSection *out = nullptr;
    if (InputSection *rel = isec->getRelocatedSection();
        rel && !(isec->flags & SHF_GROUP)) {
      out = getOutputSection(ctx, rel);
      if (out && out->relocationSection && scriptSecs.empty())
        return out->relocationSection;
    }
    StringRef name = getOutputSectionName(ctx, isec);
    if (!scriptSecs.empty()) {
      if (auto it = scriptSecs.find(CachedHashStringRef(name));
          it != scriptSecs.end())
        return it->second;
      if (out && out->relocationSection)
        return out->relocationSection;
    }
    if (out)
      return out->relocationSection = createSection(name);
    // Sections with SHT_GROUP or SHF_GROUP attributes reach here only when
    // the -r option is given: section groups are passed through as is.
    if (isec->type == SHT_GROUP || (isec->flags & SHF_GROUP))
      return createSection(name);

    auto &secs = map[CachedHashStringRef(name)];
    for (OutputSection *sec : secs) {
      // In -r links two SHF_LINK_ORDER sections are merged only if they are
      // linked to the same output section.
      if (relocatable && (isec->flags & SHF_LINK_ORDER) &&
          linkOrderOut(placed[sec->runs[0]->start]) != linkOrderOut(isec))
        continue;
      return sec;
    }
    OutputSection *os = createSection(name);
    secs.push_back(os);
    return os;
  };
  auto add = [&](InputSection *s) {
    if (!s->isLive() || s->parent)
      return;
    // --unique: every orphan gets an output section of its own.
    OutputSection *os = ctx.arg.unique
                            ? createSection(getOutputSectionName(ctx, s))
                            : addInputSec(s);
    InputRun *run = os->runs[0];
    // Until the sections are distributed: the index of the first in `placed`.
    if (run->count++ == 0)
      run->start = placed.size();
    run->hasMerge |= s->kind == InputSection::Merge;
    s->parent = os;
    placed.push_back(s);
  };

  size_t ehSource = SIZE_MAX;
  uint32_t ehIdx = 0;
  if (ctx.arg.copyRelocs)
    std::tie(ehSource, ehIdx) = findFirstEhRelSection(ctx);

  for (size_t source = 0, e = sources.size(); source != e; ++source)
    sources.forEach(source, [&](InputSection *isec, uint32_t idx) {
      if (LLVM_UNLIKELY(source > ehSource ||
                        (source == ehSource && idx >= ehIdx))) {
        add(ctx.in.ehFrame);
        ehSource = SIZE_MAX;
      }
      // --strip-debug and --strip-all drop the debug sections and their
      // relocation sections.
      if (LLVM_UNLIKELY(stripDebug)) {
        if (isDebugSection(*isec))
          return;
        if (InputSection *rel = isec->getRelocatedSection();
            rel && isDebugSection(*rel))
          return;
      }
      // In -r links, SHF_LINK_ORDER sections are added while adding their
      // parent sections: the parent's output section selects theirs.
      if (relocatable && (isec->flags & SHF_LINK_ORDER))
        return;
      // Ensure the output section for .text.foo is created before the
      // output section for .rela.text.foo.
      if (InputSection *relocated = isec->getRelocatedSection();
          relocated && relocated->kind != InputSection::EHFrame)
        add(relocated);
      add(isec);
      if (relocatable)
        for (InputSection *depSec : isec->dependentSections())
          if (depSec->flags & SHF_LINK_ORDER)
            add(depSec);
    });

  // lld's recordSection: orphans follow the sections of the output section's
  // last command if that is an input description.
  auto reserve = [](OutputSection *os) {
    InputRun *run = os->runs[0];
    if (os->commands.empty() || !os->commands.back().isInput())
      os->commands.emplace_back();
    LayoutCommand &lc = os->commands.back();
    size_t base = lc.sections.size();
    InputSection **secs = allocN<InputSection *>(base + run->count);
    std::copy(lc.sections.begin(), lc.sections.end(), secs);
    lc.sections = {secs, base + run->count};
    run->start = base;
  };
  for (auto &p : scriptSecs)
    if (p.second->runs[0]->count)
      reserve(p.second);
  for (OutputSection *os : v)
    reserve(os);
  for (InputSection *s : placed) {
    OutputSection *os = s->parent;
    os->commands.back().sections[os->runs[0]->start++] = s;
  }
  // Back from one past the last orphan to the first.
  auto rewind = [](OutputSection *os) {
    os->runs[0]->start -= os->runs[0]->count;
  };
  for (auto &p : scriptSecs)
    rewind(p.second);
  for (OutputSection *os : v)
    rewind(os);
  if (script.hasSectionsCommand &&
      ctx.arg.orphanHandling != OrphanHandlingPolicy::Place)
    script.orphanSections.append(placed.begin(), placed.end());
  addOrphanCommands(ctx, v);
}

// Two parallel passes over the sources give the order of lld's serial loop:
// count per (output section, source), then place. EmitRelocs: a relocation
// section goes to the section named after its target's output section; false
// if only the serial loop can place the sections, which then are untouched.
template <bool EmitRelocs> static bool addOrphanSectionsParallel(Ctx &ctx) {
  InputSources sources(ctx);
  OutputSectionTable table(ctx,
                           sources.numSections() + ctx.sectionCommands.size());
  const bool stripDebug = ctx.arg.strip != StripPolicy::None;
  LinkerScript &script = *ctx.script;
  // The script's sections that may get orphans.
  SmallVector<OutputSection *, 0> seeded;
  for (Command &cmd : ctx.sectionCommands) {
    if (!cmd.osec)
      continue;
    if (table.seed(cmd.osec))
      seeded.push_back(cmd.osec);
    else if (EmitRelocs)
      // Two output sections of one name have a relocation section each.
      return false;
  }
  // --emit-relocs: set if a section needs lld's serial order.
  std::atomic<bool> needsSerial{false};
  OutputSection *const ehOut = EmitRelocs ? ctx.in.ehFrame->parent : nullptr;

  // Pass 1, count.
  parallelFor(ctx, 0, sources.size(), [&](size_t source) {
    OutputSection *spare = nullptr;
    // The names of most sections map to a few literals: skip the hash.
    struct {
      const char *name = nullptr;
      OutputSection *os;
    } cache[23];
    // --emit-relocs: the name of a target's output section -> the output
    // section of its relocation sections.
    struct {
      const char *outName = nullptr;
      OutputSection *os;
    } relCache[16];
    unsigned tid = threadIndex;
    uint64_t rank = uint64_t(source) << 32;
    sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
      // --emit-relocs: the odd ranks, so that .eh_frame fits before one.
      if constexpr (EmitRelocs)
        rank = uint64_t(source) << 32 | (uint64_t(idx) * 2 + 1);
      else
        ++rank;
      if (!sec->isLive() || sec->parent)
        return;
      // --strip-debug and --strip-all drop the debug sections.
      if (LLVM_UNLIKELY(stripDebug) && isDebugSection(*sec))
        return;
      OutputSection *os;
      InputSection *relocated =
          EmitRelocs ? sec->getRelocatedSection() : nullptr;
      if (relocated) {
        if (LLVM_UNLIKELY(stripDebug) && isDebugSection(*relocated))
          return;
        StringRef outName = ".eh_frame";
        if (relocated->kind != InputSection::EHFrame) {
          // lld places a target that follows its relocation section early.
          if (!relocated->parent || relocated->shndx > sec->shndx) {
            needsSerial.store(true, std::memory_order_relaxed);
            return;
          }
          outName = relocated->parent->name;
        } else if (ehOut) {
          outName = ehOut->name;
        }
        auto &c = relCache[(uintptr_t(outName.data()) >> 3) & 15];
        if (c.outName != outName.data()) {
          c.outName = outName.data();
          // ".rela" and the name, from the arena: this is a worker.
          char *relName = allocN<char>(outName.size() + 6);
          memcpy(relName, ".rela", 5);
          memcpy(relName + 5, outName.data(), outName.size());
          relName[outName.size() + 5] = 0;
          c.os = table.get({relName, outName.size() + 5}, spare);
        }
        os = c.os;
      } else {
        unsigned slot;
        StringRef name = getPlainOutputSectionName(ctx, sec, slot);
        auto &c = cache[slot];
        if (c.name != name.data() || c.os->name.size() != name.size()) {
          c.name = name.data();
          c.os = table.get(name, spare);
        }
        os = c.os;
      }
      OutputSection::PerThread &t = os->perThread[tid];
      if (t.source != source + 1) {
        // This thread's first section of this source in os.
        t.head = t.cur = make<InputRun>(InputRun{.next = t.head,
                                                 .source = uint32_t(source),
                                                 .type = sec->type,
                                                 .flags = sec->flags,
                                                 .entsize = sec->entsize});
        t.source = source + 1;
        uint64_t f = os->firstInput.load(std::memory_order_relaxed);
        while (rank < f && !os->firstInput.compare_exchange_weak(
                               f, rank, std::memory_order_relaxed)) {
        }
      }
      InputRun *run = t.cur;
      ++run->count;
      run->orFlags |= sec->flags;
      run->p2align = std::max(run->p2align, sec->p2align);
      if (sec->kind == InputSection::Merge)
        run->hasMerge = true;
      if (sec->type != run->type || sec->entsize != run->entsize ||
          ((sec->flags ^ run->flags) & (SHF_TLS | SHF_AARCH64_PURECODE)) ||
          sec->kind == InputSection::Merge ||
          sec->kind == InputSection::Synthetic ||
          LLVM_UNLIKELY(sec->getFlagsAbove31()))
        run->uniform = false;
      if constexpr (EmitRelocs)
        run->relKinds |= relocated ? 1 : 2;
      sec->parent = os;
    });
  });

  if constexpr (EmitRelocs) {
    // lld keeps the relocation sections apart from other sections of the
    // same output section name.
    auto isMixed = [&](OutputSection *os) {
      unsigned kinds = 0;
      for (size_t i = 0, e = ctx.pool.threadCount(); i != e; ++i)
        for (InputRun *r = os->perThread[i].head; r; r = r->next)
          kinds |= r->relKinds;
      return kinds == 3;
    };
    bool serial = needsSerial.load(std::memory_order_relaxed);
    for (OutputSection *os = table.created.load(); os && !serial;
         os = os->nextCreated)
      serial = isMixed(os);
    for (size_t i = 0; i != seeded.size() && !serial; ++i)
      serial = isMixed(seeded[i]);
    if (serial) {
      // Undo pass 1.
      parallelFor(ctx, 0, sources.size(), [&](size_t source) {
        const uint32_t *claimed = script.claimedSections(source);
        sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
          if (!(claimed && claimed[idx]))
            sec->parent = nullptr;
        });
      });
      return false;
    }
    // The synthetic .eh_frame, if an orphan, is placed right before the
    // first relocation section of an input .eh_frame.
    if (OutputSection *os = ctx.in.ehFrame->parent; os && !ehOut) {
      std::pair<size_t, uint32_t> first = findFirstEhRelSection(ctx);
      if (first.first != SIZE_MAX)
        os->firstInput.store(
            std::min(os->firstInput.load(std::memory_order_relaxed),
                     uint64_t(first.first) << 32 | uint64_t(first.second) * 2),
            std::memory_order_relaxed);
    }
  }

  // Serial: sort the new output sections by their first input, which is the
  // order lld creates them in.
  SmallVector<OutputSection *, 0> v;
  for (OutputSection *os = table.created.load(); os; os = os->nextCreated)
    v.push_back(os);
  elf::sort(v, [](OutputSection *a, OutputSection *b) {
    return a->firstInput.load(std::memory_order_relaxed) <
           b->firstInput.load(std::memory_order_relaxed);
  });

  if (script.active)
    for (OutputSection *os : v)
      script.adoptOrphan(os);

  // Per output section: the runs in source order and their places.
  const size_t numThreads = ctx.pool.threadCount();
  const size_t numCreated = v.size();
  v.append(seeded.begin(), seeded.end());
  parallelForEach(ctx, v, [&](OutputSection *os) {
    size_t numRuns = 0;
    for (size_t i = 0; i != numThreads; ++i)
      for (InputRun *r = os->perThread[i].head; r; r = r->next)
        ++numRuns;
    InputRun **runs = allocN<InputRun *>(numRuns);
    numRuns = 0;
    for (size_t i = 0; i != numThreads; ++i) {
      for (InputRun *r = os->perThread[i].head; r; r = r->next)
        runs[numRuns++] = r;
      os->perThread[i] = {};
    }
    std::sort(runs, runs + numRuns, [](const InputRun *a, const InputRun *b) {
      return a->source < b->source;
    });
    uint64_t n = 0;
    for (size_t i = 0; i != numRuns; ++i) {
      runs[i]->start = n;
      n += runs[i]->count;
    }
    os->runs = {runs, numRuns};
  });
  // Serial again, as containers must not grow on workers.
  for (size_t i = 0, e = v.size(); i != e; ++i) {
    OutputSection *os = v[i];
    uint64_t n =
        os->runs.empty() ? 0 : os->runs.back()->start + os->runs.back()->count;
    if (i < numCreated) {
      os->commands.emplace_back().sections = {allocN<InputSection *>(n), n};
      continue;
    }
    if (n == 0)
      continue;
    // lld's recordSection: the orphans of a script's section follow the
    // sections of its last command if that is an input description.
    if (os->commands.empty() || !os->commands.back().isInput())
      os->commands.emplace_back();
    LayoutCommand &lc = os->commands.back();
    size_t base = lc.sections.size();
    InputSection **secs = allocN<InputSection *>(base + n);
    std::copy(lc.sections.begin(), lc.sections.end(), secs);
    lc.sections = {secs, base + n};
    for (InputRun *r : os->runs)
      r->start += base;
  }
  v.truncate(numCreated);

  // Pass 2, place.
  parallelFor(ctx, 0, sources.size(), [&](size_t source) {
    unsigned tid = threadIndex;
    const uint32_t *claimed = script.claimedSections(source);
    sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
      OutputSection *os = sec->parent;
      if (!os || !sec->isLive())
        return;
      if (LLVM_UNLIKELY(claimed != nullptr) && claimed[idx])
        return;
      OutputSection::PerThread &t = os->perThread[tid];
      if (t.source != source + 1) {
        auto it = std::partition_point(
            os->runs.begin(), os->runs.end(),
            [&](const InputRun *r) { return r->source < source; });
        t.cur = *it;
        t.cursor = 0;
        t.source = source + 1;
      }
      os->commands.back().sections[t.cur->start + t.cursor++] = sec;
    });
  });

  if (script.hasSectionsCommand &&
      ctx.arg.orphanHandling != OrphanHandlingPolicy::Place)
    for (size_t source = 0, e = sources.size(); source != e; ++source) {
      const uint32_t *claimed = script.claimedSections(source);
      sources.forEach(source, [&](InputSection *sec, uint32_t idx) {
        if (sec->parent && sec->isLive() && !(claimed && claimed[idx]))
          script.orphanSections.push_back(sec);
      });
    }
  addOrphanCommands(ctx, v);
  return true;
}

void elf::addOrphanSections(Ctx &ctx) {
  if (LLVM_LIKELY(!ctx.arg.copyRelocs)) {
    if (LLVM_UNLIKELY(ctx.arg.unique))
      addOrphanSectionsSerial(ctx);
    else
      addOrphanSectionsParallel<false>(ctx);
    return;
  }
  discardEhDependents(ctx);
  // The parallel passes name the output section of a relocation section
  // after its target's: that is lld's placement unless the link is -r or
  // mixes relocation formats.
  bool serial = ctx.arg.relocatable || ctx.arg.unique;
  for (ObjFile *f : ctx.objectFiles)
    serial |= f->hasRelSections || f->hasCrelSections;
  if (serial || !addOrphanSectionsParallel<true>(ctx))
    addOrphanSectionsSerial(ctx);
}

int elf::getPriority(StringRef s) {
  size_t pos = s.rfind('.');
  if (pos == StringRef::npos)
    return 65536;
  int v = 65536;
  if (to_integer(s.substr(pos + 1), v, 10) &&
      (pos == 6 && (s.starts_with(".ctors") || s.starts_with(".dtors"))))
    v = 65535 - v;
  return v;
}

// Sorts input sections by section name suffixes for
// __attribute__((init_priority(N))).
void OutputSection::sortInitFini() {
  for (LayoutCommand &cmd : commands) {
    if (!cmd.isInput())
      continue;
    std::vector<std::pair<int, InputSection *>> v;
    for (InputSection *s : cmd.sections)
      v.emplace_back(getPriority(s->name()), s);
    std::stable_sort(v.begin(), v.end(), [](const auto &a, const auto &b) {
      return a.first < b.first;
    });
    for (size_t i = 0; i != v.size(); ++i)
      cmd.sections[i] = v[i].second;
  }
}

// Returns true if S is in one of the many forms the compiler driver may pass
// crtbegin files.
static bool isCrt(StringRef s, StringRef beginEnd) {
  s = path::filename(s);
  if (!s.consume_back(".o"))
    return false;
  if (s.consume_front("clang_rt."))
    return s.consume_front(beginEnd);
  return s.consume_front(beginEnd) && s.size() <= 1;
}

// .ctors and .dtors are sorted by this order:
// 1. .ctors/.dtors in crtbegin (which contains a sentinel value -1).
// 2. The section is named ".ctors" or ".dtors" (priority: 65536).
// 3. The section has an optional priority value in the form of ".ctors.N" or
//    ".dtors.N" where N is a number in the form of %05u (priority: 65535-N).
// 4. .ctors/.dtors in crtend (which contains a sentinel value 0).
static bool compCtors(const InputSection *a, const InputSection *b) {
  bool beginA = isCrt(a->file->getName(), "crtbegin");
  bool beginB = isCrt(b->file->getName(), "crtbegin");
  if (beginA != beginB)
    return beginA;
  bool endA = isCrt(a->file->getName(), "crtend");
  bool endB = isCrt(b->file->getName(), "crtend");
  if (endA != endB)
    return endB;
  return getPriority(a->name()) > getPriority(b->name());
}

void OutputSection::sortCtorsDtors() {
  // A script's empty description (INSERT without SECTIONS) has no command.
  if (commands.empty())
    return;
  MutableArrayRef<InputSection *> secs = commands[0].sections;
  std::stable_sort(secs.begin(), secs.end(), compCtors);
}

std::array<uint8_t, 4> OutputSection::getFiller() const {
  if (desc && desc->filler)
    return *desc->filler;
  if (!(flags & SHF_EXECINSTR))
    return {0, 0, 0, 0};
  if (ctx.arg.relocatable && ctx.arg.emachine == EM_RISCV) {
    // Synthesized NOP bytes and ALIGN relocations might be needed between two
    // input sections. Use a NOP for the filler.
    if (ctx.arg.eflags & EF_RISCV_RVC)
      return {1, 0, 1, 0};
    return {0x13, 0, 0, 0};
  }
  return ctx.target->trapInstr;
}

static void nopInstrFill(Ctx &ctx, uint8_t *buf, size_t size) {
  if (size == 0)
    return;
  unsigned i = 0;
  ArrayRef<ArrayRef<uint8_t>> nopFiller = ctx.target->nopInstrs;
  unsigned num = size / nopFiller.back().size();
  for (unsigned c = 0; c < num; ++c) {
    memcpy(buf + i, nopFiller.back().data(), nopFiller.back().size());
    i += nopFiller.back().size();
  }
  unsigned remaining = size - i;
  if (!remaining)
    return;
  assert(nopFiller[remaining - 1].size() == remaining);
  memcpy(buf + i, nopFiller[remaining - 1].data(), remaining);
}

// Fill [Buf, Buf + Size) with Filler.
// This is used for linker script "=fillexp" command.
static void fill(uint8_t *buf, size_t size,
                 const std::array<uint8_t, 4> &filler) {
  size_t i = 0;
  for (; i + 4 < size; i += 4)
    memcpy(buf + i, filler.data(), 4);
  memcpy(buf + i, filler.data(), size - i);
}

void OutputSection::writeInputSections(size_t begin) const {
  if (LLVM_UNLIKELY(ctx.arg.copyRelocs))
    writeInputSectionsImpl<true>(begin);
  else
    writeInputSectionsImpl<false>(begin);
}

// CopyRelocs: -r or --emit-relocs, where an input section may be a
// relocation section or a SHT_GROUP section.
template <bool CopyRelocs>
void OutputSection::writeInputSectionsImpl(size_t begin) const {
  if (type == SHT_NOBITS)
    return;
  // lld writes the CREL header and body it has made, and nothing else: none
  // (a zero byte) for a section that a script's TYPE= gave this type.
  const bool reused = ctx.reusedOutput;
  if (type == SHT_CREL && !(flags & SHF_ALLOC)) {
    if (begin == 0 && LLVM_UNLIKELY(reused))
      memset(loc, 0, size());
    if (begin == 0 && !crel.empty())
      memcpy(loc, crel.data(), crel.size());
    return;
  }
  ArrayRef<InputSection *> sections = getInputSections();
  std::array<uint8_t, 4> filler = getFiller();
  // A buffer that did not start as zeros gets the zero filler written too.
  const bool fillGaps = read32le(filler.data()) != 0 || reused;
  // Write leading padding.
  if (begin == 0 && fillGaps)
    fill(loc, sections.empty() ? size() : sections[0]->outSecOff, filler);

  TargetInfo &target = *ctx.target;
  const bool relocatable = CopyRelocs && ctx.arg.relocatable;
  const bool hasFixups = ctx.branchFixups != nullptr;
  const bool splitStack =
      !relocatable && ctx.hasSplitStack.load(std::memory_order_relaxed);
  size_t numSections = sections.size();
  for (size_t i = begin, e = std::min(begin + writeTaskSize, numSections);
       i != e; ++i) {
    InputSection *s = sections[i];
    uint8_t *p = loc + s->outSecOff;
    if (s->kind == InputSection::Synthetic) {
      auto *syn = asSynthetic(s);
      if (syn->numWriteTasks() == 1)
        syn->writeTo(p, 0);
    } else if (CopyRelocs && writeRelocatableSection(ctx, *s, p)) {
      // A relocation section or a SHT_GROUP section.
    } else if (s->type != SHT_NOBITS) {
      // A compressed section is uncompressed directly into the output.
      if (LLVM_UNLIKELY(s->compressed))
        s->decompress(p);
      else if (s->size)
        memcpy(p, s->content().data(), s->size);
      if (LLVM_UNLIKELY(splitStack) && (s->flags & SHF_EXECINSTR) &&
          s->kind == InputSection::Regular &&
          static_cast<ObjFile *>(s->file)->splitStack) {
        // The section's own fixups and the calls that split-stack redirects.
        ArrayRef<BranchFixup> old = getBranchFixups(ctx, *s);
        SmallVector<BranchFixup, 0> fixups(old.begin(), old.end());
        adjustSplitStackFunctionPrologues(ctx, *s, p, p + s->size, fixups);
        if (!fixups.empty())
          target.relocateAlloc(*s, p, fixups);
        else if (s->relSecIdx)
          (s->flags & SHF_ALLOC) ? target.relocateAlloc(*s, p)
                                 : target.relocateNonAlloc(*s, p);
      } else if (s->relSecIdx) {
        // In a relocatable link the relocations stay; a non-SHF_ALLOC section
        // still gets its tombstone values.
        if (!(s->flags & SHF_ALLOC))
          target.relocateNonAlloc(*s, p);
        else if (!relocatable)
          target.relocateAlloc(*s, p);
        else
          updateImplicitAddends(ctx, *s, p);
      } else if (LLVM_UNLIKELY(hasFixups) &&
                 !getBranchFixups(ctx, *s).empty()) {
        // An erratum patch added a branch to a section without relocations.
        target.relocateAlloc(*s, p);
      }
    } else if (LLVM_UNLIKELY(reused)) {
      memset(p, 0, s->size);
    }

    // Fill gaps between sections.
    if (fillGaps) {
      uint8_t *start = p + s->size;
      uint8_t *end = i + 1 == numSections ? loc + size()
                                          : loc + sections[i + 1]->outSecOff;
      if (LLVM_UNLIKELY(s->nopFiller))
        nopInstrFill(ctx, start, end - start);
      // A SHT_GROUP section can shrink: its size is the input's.
      else if (start < end)
        fill(start, end - start, filler);
    }
  }
}

void OutputSection::flattenInputSections() {
  if (commands.size() == 1)
    return;
  size_t n = 0, numInput = 0;
  for (LayoutCommand &lc : commands)
    if (!lc.sections.empty()) {
      n += lc.sections.size();
      ++numInput;
      flat = lc.sections;
    }
  if (numInput < 2)
    return;
  InputSection **secs = allocN<InputSection *>(n);
  flat = {secs, n};
  for (LayoutCommand &lc : commands)
    secs = std::copy(lc.sections.begin(), lc.sections.end(), secs);
}

void OutputSection::writeDataCommands() const {
  // writeInputSectionsImpl: lld returns before it gets to the data commands.
  if (type == SHT_CREL && !(flags & SHF_ALLOC))
    return;
  for (const LayoutCommand &lc : commands) {
    if (lc.isInput())
      continue;
    auto *data = dyn_cast<ByteCommand>(lc.ast);
    if (!data)
      continue;
    uint64_t v = ctx.script->eval(data->expression).getValue();
    uint8_t *buf = loc + lc.offset;
    if (data->size == 1)
      *buf = v;
    else if (data->size == 2)
      write16(ctx, buf, v);
    else if (data->size == 4)
      write32(ctx, buf, v);
    else
      write64(ctx, buf, v);
  }
}

void OutputSection::finalize() {
  const bool isRel = ctx.arg.copyRelocs && isStaticRelSecType(type);
  if (LLVM_LIKELY(!(flags & SHF_LINK_ORDER) && type != SHT_GROUP && !isRel))
    return;
  ArrayRef<InputSection *> sections = getInputSections();
  InputSection *first = sections.empty() ? nullptr : sections[0];

  // We must preserve the link order dependency of sections with the
  // SHF_LINK_ORDER flag. The dependency is indicated by the sh_link field. We
  // need to translate the InputSection sh_link to the OutputSection sh_link,
  // all InputSections in the OutputSection have the same dependency.
  if ((flags & SHF_LINK_ORDER) && first) {
    if (first == ctx.in.armExidx)
      link = ctx.in.armExidx->getLinkOrderDep()->parent->sectionIndex;
    else if (first->flags & SHF_LINK_ORDER)
      if (InputSection *d = first->getLinkOrderDep())
        link = d->parent->sectionIndex;
  }

  if (type == SHT_GROUP)
    return finalizeShtGroup(ctx, *this, first);
  // Skip if 'first' is synthetic, i.e. not a section created by --emit-relocs
  // (.rela.dyn, whose type an empty synthetic .rela.plt can set).
  if (!isRel || !first || first->kind == InputSection::Synthetic)
    return;

  link = ctx.in.symTab->parent->sectionIndex;
  // sh_info for SHT_REL[A] sections should contain the section header index of
  // the section to which the relocation applies.
  info = getOutputSection(ctx, first->getRelocatedSection())->sectionIndex;
  flags |= SHF_INFO_LINK;
  // Finalize the content of non-alloc CREL.
  if (type == SHT_CREL)
    finalizeNonAllocCrel(ctx, *this);
}
