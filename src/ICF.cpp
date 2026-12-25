//===- ICF.cpp - port of lld/ELF/ICF.cpp ----------------------------------===//

// --icf: folds each class of identical sections into its first member in
// input order; the classes are lld's whatever the hashes and the threads.

#include "ICF.h"
#include "Driver.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Support/Hash.h"
#include "Support/LEB128.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "Support/Timer.h"
#include "SymbolTable.h"
#include "SyntheticSections.h"
#include "Target.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// What a relocation refers to, as far as lld's constantEq tells two apart.
struct Target {
  enum Kind : uint32_t {
    // Not a final definition, or one in a section of another kind: only the
    // same symbol with the same addend is equal.
    Symbolic,
    Absolute,
    // An offset in a merged section.
    Merged,
    // An offset in a section that is placed as is.
    Direct,
  } kind;
  // Symbolic: 1 + the index of a local symbol, 0 for a global.
  uint32_t local;
  // Symbolic: the Symbol, or the file of a local. Merged, Direct: the section.
  const void *p;
  // Symbolic: the addend. Else the value or offset the relocation computes.
  uint64_t v;
};

// The relocations of a section as lld's ICF reads them: records with an
// addend, which for SHT_REL is 0 (the implicit addend is read only for a
// mergeable target).
struct IcfRels {
  ArrayRef<Elf_Rela> relas;
  bool rel;
  const InputSection *sec;
  explicit IcfRels(const InputSection *s) : sec(s) {
    RelsOrRelas r = s->relsOrRelas();
    rel = r.areRelocsRel();
    relas = r.isRela() ? ArrayRef<Elf_Rela>(r.relas) : getDecodedRelas(*s, r);
  }
  uint64_t addend(const Elf_Rela &r) const { return rel ? 0 : r.r_addend; }
};

// A class: positions [begin, end) of `order`.
struct Range {
  uint32_t begin, end;
};

class ICF {
public:
  ICF(Ctx &ctx) : ctx(ctx) {}
  void run();

private:
  void markSectionsWithLSDA();
  void numberCandidates();
  void hashCandidates();
  void propagateHashes();
  void sortCandidates();
  template <auto Eq> bool segregate();
  void fold();
  void printSections();
  void redirectSymbols();
  void removeFolded();

  Target resolve(const ObjFile &f, const IcfRels &rels,
                 const Elf_Rela &r) const;
  bool equalsConstant(uint32_t a, uint32_t b) const;
  bool equalsVariable(uint32_t a, uint32_t b) const;

  Ctx &ctx;
  // Candidates are numbered in input order: lld's index in ctx.inputSections.
  uint32_t n = 0;
  // Per candidate.
  InputSection **secs = nullptr;
  uint64_t *hashes = nullptr;
  // The candidates its relocations refer to, in relocation order.
  ArrayRef<uint32_t> *edges = nullptr;
  // The class: the position in `order` of its first member.
  uint32_t *classes = nullptr;
  // The candidates, each class consecutive and in input order.
  uint32_t *order = nullptr;
  // The classes with more than one member.
  SmallVector<Range, 0> ranges;
};
} // namespace

// The entry of a section in ObjFile::icfIds, or nullptr if it has none.
static std::atomic<uint32_t> *icfId(const InputSection *s) {
  if (s->kind != InputSection::Regular || !s->shndx)
    return nullptr;
  std::atomic<uint32_t> *ids = static_cast<const ObjFile *>(s->file)->icfIds;
  return ids ? &ids[s->shndx] : nullptr;
}

static void keepUnique(const InputSection *s) {
  if (std::atomic<uint32_t> *id = icfId(s))
    if (!id->load(std::memory_order_relaxed))
      id->store(1, std::memory_order_relaxed);
}

// Returns true if section S is subject of ICF.
static bool isEligible(const InputSection *s) {
  if (!s->isLive() || !(s->flags & SHF_ALLOC))
    return false;

  // SHF_LINK_ORDER sections are ICF'd as a unit with their dependent sections,
  // so we don't consider them for ICF individually.
  if (s->flags & SHF_LINK_ORDER)
    return false;

  // Don't merge writable sections. .data.rel.ro sections are marked as writable
  // but are semantically read-only.
  const char *name = s->nameData;
  if ((s->flags & SHF_WRITE) && (strncmp(name, ".data.rel.ro", 12) != 0 ||
                                 (name[12] != '.' && name[12] != 0)))
    return false;

  // A user program may enumerate sections named with a C identifier using
  // __start_* and __stop_* symbols. We cannot ICF any such sections because
  // that could change program semantics.
  if (name[0] != '.')
    return !isValidCIdentifier(name);

  // .init and .fini contains instructions that must be executed to initialize
  // and finalize the process. They cannot and should not be merged.
  return strcmp(name, ".init") != 0 && strcmp(name, ".fini") != 0;
}

// Record sections that define symbols mentioned in --keep-unique <symbol>
// and symbols referred to by address-significance tables. These sections are
// ineligible for ICF.
static void findKeepUniqueSections(Ctx &ctx, ArrayRef<StringRef> names) {
  for (StringRef name : names) {
    Symbol *d = ctx.symtab->find(name);
    if (!d || !d->isDefined() || !d->section) {
      Warn(ctx) << "could not find symbol " << name << " to keep unique";
      continue;
    }
    keepUnique(d->section);
  }

  // --icf=all --ignore-data-address-equality means that we can ignore
  // the dynsym and address-significance tables entirely.
  if (ctx.arg.icf == ICFLevel::All && ctx.arg.ignoreDataAddressEquality)
    return;

  // The section is address-significant. We don't need to keep text sections
  // unique under --icf=all even if they are.
  const bool icfSafe = ctx.arg.icf == ICFLevel::Safe;
  auto markAddrsig = [&](const InputSection *sec) {
    if (sec && (icfSafe || !(sec->flags & SHF_EXECINSTR)))
      keepUnique(sec);
  };

  // Symbols in the dynsym could be address-significant in other executables
  // or DSOs, so we conservatively mark them as address-significant.
  parallelForEach(
      ctx, ctx.symtab->getSymbols(),
      [&](Symbol *sym) {
        if (sym->isExported && sym->isDefined())
          markAddrsig(sym->section);
      },
      4096);

  // Visit the address-significance table in each object file and mark each
  // referenced symbol as address-significant.
  parallelForDiags(ctx, 0, ctx.objectFiles.size(), [&](size_t fi) {
    ObjFile *f = ctx.objectFiles[fi];
    auto mark = [&](uint32_t i) { markAddrsig(SymRef(*f, i).getSection()); };
    const uint32_t numSyms = f->getELFSyms().size();
    if (!f->addrsigSec) {
      // If an object file does not have an address-significance table,
      // conservatively mark all of its symbols as address-significant.
      for (uint32_t i = 0; i != numSyms; ++i)
        mark(i);
      return;
    }
    ArrayRef<uint8_t> contents = f->getSectionContents(*f->addrsigSec);
    const uint8_t *cur = contents.begin();
    while (cur != contents.end()) {
      unsigned size;
      const char *err = nullptr;
      uint64_t symIndex = decodeULEB128(cur, &size, contents.end(), &err);
      if (err) {
        Err(ctx) << f << ": could not decode addrsig section: " << err;
        break;
      }
      if (symIndex >= numSyms) {
        Err(ctx) << f << ": out of range symbol index " << symIndex
                 << " in addrsig section";
        break;
      }
      mark(symIndex);
      cur += size;
    }
  });
}

// Two text sections may have identical content and relocations but different
// LSDA, e.g. the two functions may have catch blocks of different types. If a
// text section is referenced by a .eh_frame FDE with LSDA, it is not eligible.
void ICF::markSectionsWithLSDA() {
  ArrayRef<EhInputSection *> eh = ctx.in.ehFrame->sections;
  parallelForDiags(ctx, 0, eh.size(), [&](size_t i) {
    const EhInputSection &sec = *eh[i];
    SmallVector<bool, 4> ciesWithLSDA;
    for (const EhSectionPiece &cie : ArrayRef(sec.cies, sec.numCies))
      ciesWithLSDA.push_back(hasLSDA(sec, cie));
    for (const EhSectionPiece &fde : ArrayRef(sec.fdes, sec.numFdes))
      if (ciesWithLSDA[fde.cie])
        if (const InputSection *s = isFdeLive(sec, fde))
          keepUnique(s);
  });
}

// Propagation mixes a self-referencing section's hash with itself, so mix(h, h)
// must not be a constant.
static uint64_t mix(uint64_t h, uint64_t v) {
  return (h + v) * 0x9e3779b97f4a7c15;
}

// A hash of what is cheap to read: the size, the flags, the size of the
// relocations and the first bytes of a section. Identical sections agree on it.
static uint64_t hashSample(const InputSection *s) {
  ArrayRef<uint8_t> data = s->content();
  uint64_t h = 0;
  if (data.data() && data.size())
    h = xxh3_64bits(data.data(), std::min<size_t>(data.size(), 128));
  auto *f = static_cast<const ObjFile *>(s->file);
  uint64_t relSize = 0;
  if (s->relSecIdx) {
    const Elf_Shdr &rel = f->getELFShdrs()[s->relSecIdx];
    // CREL as the size of RELA: the two may be equal.
    relSize = LLVM_UNLIKELY(rel.sh_type == SHT_CREL)
                  ? s->relsOrRelas().crels.size() * sizeof(Elf_Rela)
                  : uint64_t(rel.sh_size);
  }
  return mix(mix(h, s->size), relSize << 32 | s->flags);
}

// Numbers the candidates: the eligible sections that share their hashSample
// with another one. ObjFile::icfIds becomes 1 + the number of a candidate, and
// 0 for any other section.
void ICF::numberCandidates() {
  ArrayRef<ObjFile *> files = ctx.objectFiles;
  size_t numSections = 0;
  for (ObjFile *f : files)
    numSections += f->getSections().size();

  // Two bits per hashSample slot: bit 0 if a section has it, bit 1 if two
  // do. Two hashes in one slot only make candidates of sections that stay.
  const size_t numSlots = 4 * std::bit_ceil(numSections | 1024);
  auto *slots = callocN<std::atomic<uint8_t>>(numSlots / 4);
  auto relaxed = std::memory_order_relaxed;
  InputSection *discarded = ctx.discardedSec;
  parallelFor(ctx, 0, files.size(), [&](size_t fi) {
    ObjFile &f = *files[fi];
    ArrayRef<InputSection *> sections = f.getSections();
    for (size_t i = 0, e = sections.size(); i != e; ++i) {
      InputSection *s = sections[i];
      uint32_t id = 0;
      if (s && s != discarded && s->kind == InputSection::Regular &&
          !f.icfIds[i].load(relaxed) && isEligible(s)) {
        uint64_t h = hashSample(s);
        uint32_t slot = (h ^ h >> 32) & (numSlots - 1), shift = slot % 4 * 2;
        std::atomic<uint8_t> &bits = slots[slot / 4];
        if (!(bits.load(relaxed) >> shift & 2) &&
            (bits.fetch_or(1 << shift, relaxed) >> shift & 1))
          bits.fetch_or(2 << shift, relaxed);
        id = 1 + slot;
      }
      f.icfIds[i].store(id, relaxed);
    }
  });
  // icfIds is 1 + the slot of an eligible section.
  auto sharesSlot = [&](uint32_t id) {
    return id && (slots[(id - 1) / 4].load(relaxed) >> (id - 1) % 4 * 2 & 2);
  };
  uint32_t *firstCandidate = allocN<uint32_t>(files.size());
  parallelFor(ctx, 0, files.size(), [&](size_t fi) {
    ObjFile &f = *files[fi];
    uint32_t count = 0;
    for (size_t i = 0, e = f.getSections().size(); i != e; ++i)
      count += sharesSlot(f.icfIds[i].load(relaxed));
    firstCandidate[fi] = count;
  });
  for (size_t fi = 0; fi != files.size(); ++fi)
    n += std::exchange(firstCandidate[fi], n);

  secs = allocN<InputSection *>(n);
  parallelFor(ctx, 0, files.size(), [&](size_t fi) {
    ObjFile &f = *files[fi];
    ArrayRef<InputSection *> sections = f.getSections();
    uint32_t idx = firstCandidate[fi];
    for (size_t i = 0, e = sections.size(); i != e; ++i) {
      uint32_t id = 0;
      if (sharesSlot(f.icfIds[i].load(relaxed))) {
        secs[idx] = sections[i];
        id = ++idx;
      }
      f.icfIds[i].store(id, relaxed);
    }
  });
}

// 1 + the number of a candidate, 0 for any other section.
static uint32_t getCandidateId(const void *sec) {
  std::atomic<uint32_t> *id = icfId(static_cast<const InputSection *>(sec));
  return id ? id->load(std::memory_order_relaxed) : 0;
}

LLVM_ATTRIBUTE_ALWAYS_INLINE Target ICF::resolve(const ObjFile &f,
                                                 const IcfRels &rels,
                                                 const Elf_Rela &r) const {
  uint64_t addend = rels.addend(r);
  uint32_t symIdx = r.getSymbol();
  SymRef ref = f.getSymbol(symIdx);
  Target symbolic;
  const InputSection *sec;
  uint64_t value;
  bool isSection;
  if (ref.isLocal()) {
    symbolic = {Target::Symbolic, symIdx + 1, &f, addend};
    if (!ref.isLocalDefined())
      return symbolic;
    const Elf_Sym &es = ref.elfSym();
    sec = ref.localSection();
    value = es.st_value;
    isSection = es.getType() == STT_SECTION;
  } else {
    // Different symbols compare equal only if both values are final: not a
    // linker script placeholder (assigned later) and not preemptible.
    const Symbol &sym = *ref.global();
    symbolic = {Target::Symbolic, 0, &sym, addend};
    if (!sym.isDefined() || sym.scriptDefined || sym.isPreemptible)
      return symbolic;
    sec = sym.section;
    value = sym.value;
    isSection = sym.isSection();
  }

  if (!sec)
    return {Target::Absolute, 0, nullptr, value + addend};
  if (sec->isDirectToOS())
    return {Target::Direct, 0, sec, value + addend};
  if (sec->kind != InputSection::Merge)
    return symbolic;
  if (rels.rel)
    addend = ctx.target->getImplicitAddend(rels.sec->content(), r.r_offset,
                                           r.getType());
  // A section symbol's addend is not validated until the relocation is
  // applied: an offset outside the section is never equal to another.
  auto *ms = static_cast<const MergeInputSection *>(sec);
  if (isSection ? addend >= ms->size : !ms->numPieces)
    return symbolic;
  return {Target::Merged, 0, ms->mergedSec,
          isSection ? ms->getParentOffset(addend)
                    : ms->getParentOffset(value) + addend};
}

// Hashes what equalsConstant compares, with the address of a section that is
// no candidate. Candidate targets are recorded as edges instead.
void ICF::hashCandidates() {
  hashes = allocN<uint64_t>(n);
  edges = allocN<ArrayRef<uint32_t>>(n);
  parallelForDiags(
      ctx, 0, n,
      [&](size_t i) {
        const InputSection *s = secs[i];
        auto &f = *static_cast<const ObjFile *>(s->file);
        ArrayRef<uint8_t> data = s->content();
        uint64_t h = 0;
        if (data.data() && data.size())
          h = xxh3_64bits(data.data(), data.size());
        h = mix(h, s->size);
        IcfRels rels(s);
        uint32_t *begin = allocN<uint32_t>(rels.relas.size()), *edge = begin;
        for (const Elf_Rela &r : rels.relas) {
          Target t = resolve(f, rels, r);
          h = mix(h, r.r_offset);
          h = mix(h, uint64_t(t.kind) << 32 | r.getType());
          h = mix(h, t.v);
          if (t.kind == Target::Symbolic) {
            auto *sym = static_cast<const Symbol *>(t.p);
            h = mix(h, t.local ? t.local
                               : uint64_t(sym->hashTag) << 32 | sym->nameSize);
          } else if (t.kind == Target::Direct) {
            if (uint32_t id = getCandidateId(t.p))
              *edge++ = id - 1;
            else
              h = mix(h, uintptr_t(t.p));
          }
        }
        edges[i] = {begin, edge};
        hashes[i] = h;
      },
      256);
}

// Each round saves up to one round of equalsVariable.
void ICF::propagateHashes() {
  uint64_t *next = allocN<uint64_t>(n);
  for (int round = 7; round--;) {
    parallelFor(
        ctx, 0, n,
        [&](size_t i) {
          uint64_t h = hashes[i];
          for (uint32_t target : edges[i])
            h = mix(h, hashes[target]);
          next[i] = h;
        },
        1024);
    std::swap(hashes, next);
  }
}

// Compare "non-moving" part of two InputSections, namely everything
// except the classes of the candidates that their relocations refer to.
bool ICF::equalsConstant(uint32_t a, uint32_t b) const {
  const InputSection *sa = secs[a], *sb = secs[b];
  // If two sections have different output sections, we cannot merge them.
  if (sa->flags != sb->flags || sa->size != sb->size ||
      sa->parent != sb->parent ||
      sa->getFlagsAbove31() != sb->getFlagsAbove31())
    return false;
  // Two SHT_NOBITS sections have no bytes to compare; two empty sections
  // are equal whatever their types.
  const uint8_t *da = sa->content().data(), *db = sb->content().data();
  if (sa->size && (!da != !db || (da && memcmp(da, db, sa->size) != 0)))
    return false;

  // A REL addend is in the contents and a RELA or CREL one is not.
  IcfRels xa(sa), xb(sb);
  if (xa.rel != xb.rel)
    return false;
  ArrayRef<Elf_Rela> ra = xa.relas, rb = xb.relas;
  if (ra.size() != rb.size())
    return false;
  auto &fa = *static_cast<const ObjFile *>(sa->file);
  auto &fb = *static_cast<const ObjFile *>(sb->file);
  for (size_t i = 0; i != ra.size(); ++i) {
    const Elf_Rela &x = ra[i], &y = rb[i];
    if (x.r_offset != y.r_offset || x.getType() != y.getType())
      return false;
    Target ta = resolve(fa, xa, x), tb = resolve(fb, xb, y);
    if (ta.kind != tb.kind || ta.local != tb.local || ta.v != tb.v)
      return false;
    // Two sections are the same if both are candidates: equalsVariable
    // compares their classes.
    if (ta.p != tb.p && !(ta.kind == Target::Direct && getCandidateId(ta.p) &&
                          getCandidateId(tb.p)))
      return false;
  }
  return true;
}

// Compare "moving" part of two InputSections, namely relocation targets.
bool ICF::equalsVariable(uint32_t a, uint32_t b) const {
  return std::equal(
      edges[a].begin(), edges[a].end(), edges[b].begin(),
      [&](uint32_t x, uint32_t y) { return classes[x] == classes[y]; });
}

// Orders the candidates by (hash, number), a counting sort on the top bits of
// the hash and then a sort of each bucket; equal hashes make a class.
void ICF::sortCandidates() {
  constexpr size_t chunkSize = 4096, numBuckets = 256;
  const size_t numChunks = (n + chunkSize - 1) / chunkSize;
  auto forChunk = [&](size_t c, auto fn) {
    for (size_t i = c * chunkSize, e = std::min<size_t>(i + chunkSize, n);
         i != e; ++i) {
      // mix()'s low bits depend only on the inputs' low bits. Fold the high
      // half.
      uint32_t h = hashes[i] ^ hashes[i] >> 32;
      fn(h >> 24, uint64_t(h) << 32 | i);
    }
  };
  // Per chunk and bucket: the count, then the position of the next key.
  uint32_t *pos = allocN<uint32_t>(numChunks * numBuckets);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t *p = pos + c * numBuckets;
    std::fill_n(p, numBuckets, 0);
    forChunk(c, [&](uint32_t bucket, uint64_t) { ++p[bucket]; });
  });
  uint32_t bucketBegin[numBuckets + 1];
  uint32_t total = 0;
  for (size_t b = 0; b != numBuckets; ++b) {
    bucketBegin[b] = total;
    for (size_t c = 0; c != numChunks; ++c)
      total += std::exchange(pos[c * numBuckets + b], total);
  }
  bucketBegin[numBuckets] = total;
  uint64_t *keys = allocN<uint64_t>(n);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    uint32_t *p = pos + c * numBuckets;
    forChunk(c,
             [&](uint32_t bucket, uint64_t key) { keys[p[bucket]++] = key; });
  });

  order = allocN<uint32_t>(n);
  classes = allocN<uint32_t>(n);
  SmallVector<Range, 0> bucketRanges[numBuckets];
  parallelFor(ctx, 0, numBuckets, [&](size_t b) {
    const uint32_t begin = bucketBegin[b], end = bucketBegin[b + 1];
    std::sort(keys + begin, keys + end);
    for (uint32_t i = begin, j; i != end; i = j) {
      for (j = i; j != end && keys[j] >> 32 == keys[i] >> 32; ++j) {
        order[j] = uint32_t(keys[j]);
        classes[order[j]] = i;
      }
      if (j - i > 1)
        bucketRanges[b].push_back({i, j});
    }
  });
  for (SmallVector<Range, 0> &v : bucketRanges)
    ranges.append(v.begin(), v.end());
}

// Splits every class into the classes of Eq, each in the order it had: the
// members equal to the first, then the rest again. Returns true if one split.
template <auto Eq> bool ICF::segregate() {
  constexpr size_t chunkSize = 256;
  struct Task {
    // What the chunk's classes became: those with more than one member, and
    // those that are no longer at the start of their old class.
    SmallVector<Range, 0> ranges, moved;
  };
  const size_t numTasks = (ranges.size() + chunkSize - 1) / chunkSize;
  SmallVector<Task, 0> tasks(numTasks);
  parallelFor(ctx, 0, numTasks, [&](size_t t) {
    SmallVector<uint32_t, 0> rest;
    for (Range r : ArrayRef(ranges).slice(t * chunkSize).take_front(chunkSize))
      for (const uint32_t oldBegin = r.begin; r.begin != r.end;) {
        uint32_t first = order[r.begin], mid = r.begin + 1;
        rest.clear();
        for (uint32_t i = mid; i != r.end; ++i) {
          if ((this->*Eq)(first, order[i]))
            order[mid++] = order[i];
          else
            rest.push_back(order[i]);
        }
        std::copy(rest.begin(), rest.end(), order + mid);
        if (mid - r.begin > 1)
          tasks[t].ranges.push_back({r.begin, mid});
        if (r.begin != oldBegin)
          tasks[t].moved.push_back({r.begin, mid});
        r.begin = mid;
      }
  });
  // The classes are written only now: every comparison sees the same ones,
  // whatever the threads do.
  parallelFor(ctx, 0, numTasks, [&](size_t t) {
    for (Range r : tasks[t].moved)
      for (uint32_t i = r.begin; i != r.end; ++i)
        classes[order[i]] = r.begin;
  });
  ranges.clear();
  bool split = false;
  for (Task &t : tasks) {
    ranges.append(t.ranges.begin(), t.ranges.end());
    split |= !t.moved.empty();
  }
  return split;
}

// Merge sections by the equivalence class.
void ICF::fold() {
  auto forEachFolded = [&](auto fn) {
    parallelFor(
        ctx, 0, ranges.size(),
        [&](size_t i) {
          InputSection *kept = secs[order[ranges[i].begin]];
          for (uint32_t j = ranges[i].begin + 1; j != ranges[i].end; ++j)
            fn(kept, secs[order[j]]);
        },
        64);
  };
  forEachFolded([](InputSection *kept, InputSection *s) {
    kept->p2align = std::max(kept->p2align, s->p2align);
    s->markDead();
    s->file->setSection(s->shndx, kept);
  });

  // At this point we know sections merged are fully identical and hence we
  // want to remove duplicate implicit dependencies such as link order and
  // relocation sections. Like a section that --gc-sections found dead, a
  // dependent leaves the section table: its local symbols become undefined.
  InputSection *discarded = ctx.discardedSec;
  // Two classes may have members with dependents in one file.
  std::mutex mu;
  forEachFolded([&](InputSection *, InputSection *s) {
    auto &f = *static_cast<ObjFile *>(s->file);
    for (InputSection *dep : s->dependentSections()) {
      // Skip a dependent that has left the section table.
      if (f.getSections()[dep->shndx] != dep)
        continue;
      dep->markDead();
      std::lock_guard<std::mutex> lock(mu);
      f.dropSection(dep->shndx, discarded);
      // lld leaves the relocation section of a dead dependent in the output.
      if (f.deadDependents)
        f.deadDependents[dep->shndx] = dep;
    }
  });
}

// Print classes in input order, independent of the hash.
void ICF::printSections() {
  std::sort(ranges.begin(), ranges.end(),
            [&](Range a, Range b) { return order[a.begin] < order[b.begin]; });
  for (Range r : ranges) {
    Msg(ctx) << "selected section " << secs[order[r.begin]];
    for (uint32_t i = r.begin + 1; i != r.end; ++i)
      Msg(ctx) << "  removing identical section " << secs[order[i]];
  }
}

// Change Defined symbol's section field to the canonical one. A local symbol
// has no field: it finds the kept section in the section table.
void ICF::redirectSymbols() {
  InputSection *discarded = ctx.discardedSec;
  parallelForEach(
      ctx, ctx.symtab->getSymbols(),
      [&](Symbol *sym) {
        if (!sym->isDefined())
          return;
        InputSection *s = sym->section;
        if (!s || s->isLive() || s->kind != InputSection::Regular || !s->shndx)
          return;
        InputSection *kept = s->file->getSections()[s->shndx];
        if (kept != s && kept != discarded) {
          sym->section = kept;
          sym->folded = true;
        }
      },
      4096);
}

// The input section lists were made before ICF. Remove what it made dead.
void ICF::removeFolded() {
  for (Command &cmd : ctx.sectionCommands) {
    if (!cmd.osec)
      continue;
    for (LayoutCommand &lc : cmd.osec->commands) {
      if (!lc.isInput())
        continue;
      MutableArrayRef<InputSection *> v = lc.sections;
      auto *end = std::remove_if(v.begin(), v.end(),
                                 [](InputSection *s) { return !s->isLive(); });
      lc.sections = v.slice(0, end - v.begin());
    }
  }
}

// The main function of ICF.
void ICF::run() {
  markSectionsWithLSDA();
  numberCandidates();
  hashCandidates();
  propagateHashes();
  sortCandidates();
  segregate<&ICF::equalsConstant>();
  // A split may make two relocations that referred to one class refer to two.
  int rounds = 2;
  while (segregate<&ICF::equalsVariable>())
    ++rounds;
  Log(ctx) << "ICF needed " << rounds << " iterations";

  fold();
  if (ctx.arg.printIcfSections)
    printSections();
  redirectSymbols();
  removeFolded();
}

void elf::doIcf(Ctx &ctx, ArrayRef<StringRef> keepUnique) {
  {
    Timer t("addrsig");
    parallelForEach(ctx, ctx.objectFiles, [&](ObjFile *f) {
      size_t size = f->getSections().size();
      f->icfIds = callocN<std::atomic<uint32_t>>(size);
      if (ctx.arg.copyRelocs)
        f->deadDependents = callocN<InputSection *>(size);
    });
    findKeepUniqueSections(ctx, keepUnique);
  }
  TimeTraceScope timeScope("ICF");
  Timer t("icf");
  ICF(ctx).run();
}
