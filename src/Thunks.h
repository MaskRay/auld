//===- Thunks.h - lld/ELF/Thunks.h and lld's ThunkCreator -------*- C++ -*-===//
#ifndef LLD_ELF_THUNKS_H
#define LLD_ELF_THUNKS_H

#include "SyntheticSections.h"

namespace lld::elf {
struct Thunk;
class ThunkSection;

// A branch of an input section that does not go where its relocation says.
// lld rewrites the Relocation record; a mapped input cannot be rewritten, so
// a section with such branches has a list of these, sorted by relIdx.
struct BranchFixup {
  // The relocation that is replaced. From the section's relocation count on:
  // a branch the linker added, applied after the section's relocations.
  uint32_t relIdx;
  // Not 0: a relocation `type` at `offset` against dest + addend takes its
  // place (erratum patches, --branch-to-branch). 0 without a thunk:
  // the relocation is not applied.
  uint32_t type = 0;
  uint64_t offset = 0;
  SymRef dest;
  int64_t addend = 0;
  // Not null: the branch goes to this thunk's symbol instead.
  Symbol *thunk = nullptr;
  // x86-64 --branch-to-branch: the jump that was followed has an
  // R_X86_64_PC32, so that the value is never a PLT entry.
  bool direct = false;
  // Split-stack: the value is the destination's PLT entry even if it has
  // none (lld keeps the expression of the call of __morestack).
  bool plt = false;
  // x86-64: a GOT load that is not relaxed, as its target is out of reach.
  bool got = false;
  // x86-64 --optimize-bb-jumps: not 0: the Jcc in front of the place gets
  // this second opcode byte, that of the inverse condition.
  uint8_t jcc = 0;
};

// The fixups of every section that has some, in maps of their own locks.
struct BranchFixups {
  struct Shard {
    std::mutex mu;
    DenseMap<const InputSection *, SmallVector<BranchFixup, 0>> map;
  };
  Shard shards[64];
  Shard &shard(const InputSection &sec) {
    return shards[(uintptr_t(&sec) >> 6) * 0x9e3779b97f4a7c15 >> 58];
  }
};

// Empty for almost every section; ctx.branchFixups is null in most links.
inline ArrayRef<BranchFixup> getBranchFixups(Ctx &ctx,
                                             const InputSection &sec) {
  if (LLVM_LIKELY(!ctx.branchFixups))
    return {};
  auto &map = ctx.branchFixups->shard(sec).map;
  auto it = map.find(&sec);
  if (it == map.end())
    return {};
  return it->second;
}
// The fixup of relocation `relIdx` in the list `fixups`, or null.
const BranchFixup *findFixup(ArrayRef<BranchFixup> fixups, uint32_t relIdx);
// lld's Relocation record `relIdx` of `sec`: the input's relocation, or what an
// earlier step made of it.
BranchFixup getRecord(Ctx &, const InputSection &sec, uint32_t relIdx);
// Adds `fx` to a list, in place of the fixup of the same relocation if any.
void setFixup(SmallVector<BranchFixup, 0> &fixups, const BranchFixup &fx);
// The same for the list of `sec`.
void setFixup(Ctx &, const InputSection &sec, const BranchFixup &fx);
// A relIdx for a branch that the linker adds to `sec`: behind the section's
// relocations and the branches added before.
uint32_t getAddedFixupIdx(Ctx &, const InputSection &sec);

// The PC offset that a branch of relocation `type` reads: 4 or 8 on ARM, 0 else.
int64_t getPCBias(Ctx &, uint32_t type);
// PPC64: loads the address at `addr` into r12 and branches to it; the address
// is relative to the TOC base (r2) if `toc`, else to `p` (r12).
void writePPC64LoadAndBranch(Ctx &, uint8_t *buf, uint64_t p, uint64_t addr,
                             bool toc = true);

// A container for one or more linker generated thunks. Instances of these
// thunks including ARM interworking and Mips LA25 PI to non-PI thunks.
class ThunkSection final : public SyntheticSection {
public:
  // ThunkSection in OS, with desired outSecOff of Off
  ThunkSection(Ctx &, OutputSection *os, uint64_t off, uint32_t pass);

  // Add a newly created Thunk to this container:
  // Thunk is given offset from start of this InputSection
  // Thunk defines a symbol in this InputSection that can be used as target
  // of a relocation
  void addThunk(Thunk *t);
  void writeTo(uint8_t *buf, size_t) override;
  bool assignOffsets();
  void sortByDestination();

  // The pass of createThunks that made this section.
  const uint32_t pass;

  // When true, round up reported size of section to 4 KiB. See comment
  // in addThunkSection() for more details.
  bool roundUpSizeForErrata = false;

private:
  SmallVector<Thunk *, 0> thunks;
  // The size before rounding; InputSection::size is lld's getSize().
  uint64_t thunksSize = 0;
};

// Calls fn(OutputSection *, LayoutCommand *) for every input command of an
// executable output section.
template <class F> void forEachInputSectionDescription(Ctx &ctx, F fn) {
  for (OutputSection *os : ctx.outputSections) {
    if (!(os->flags & llvm::ELF::SHF_ALLOC) ||
        !(os->flags & llvm::ELF::SHF_EXECINSTR))
      continue;
    for (LayoutCommand &cmd : os->commands)
      if (cmd.isInput())
        fn(os, &cmd);
  }
}

// Merges `added` into the sections of `isd`, both in the order of outSecOff.
// Those that isAdded is true for go first among sections at the same offset.
template <class T>
void insertByOffset(LayoutCommand &isd, ArrayRef<T *> added,
                    bool (*isAdded)(const InputSection *)) {
  // The span is replaced, never grown.
  const size_t n = isd.sections.size() + added.size();
  auto **tmp = allocN<InputSection *>(n);
  std::merge(isd.sections.begin(), isd.sections.end(), added.begin(),
             added.end(), tmp,
             [=](const InputSection *a, const InputSection *b) {
               if (a->outSecOff != b->outSecOff)
                 return a->outSecOff < b->outSecOff;
               return isAdded(a) && !isAdded(b);
             });
  isd.sections = {tmp, n};
}

// lld's ThunkCreator: redirects the branches that cannot reach their
// destinations through thunks, and places the thunks.
class ThunkCreator {
public:
  ThunkCreator(Ctx &ctx) : ctx(ctx) {}
  // Return true if Thunks have been added to OutputSections
  bool createThunks(uint32_t pass);

private:
  // A section that is not settled or, in a scanAll pass, near; `rels` are its
  // out of range branches, in ascending order.
  struct Candidates {
    InputSection *sec;
    ArenaVec<uint32_t> rels;
    // A branch is in range by less than TargetInfo::thunkSlack.
    bool near;
    // redirectBranches would change nothing.
    bool settled;
  };
  // ((section, offset), addend).
  using ThunkKey = std::pair<std::pair<const void *, uint64_t>, int64_t>;

  MutableArrayRef<Candidates> collectCandidates(LayoutCommand &isd);
  bool isSettled(const InputSection &sec, const ArenaVec<uint32_t> &rels,
                 bool &near);
  bool isNear(uint32_t type, uint64_t src, const Symbol &thunk);
  bool redirectBranches(OutputSection *os, LayoutCommand *isd,
                        InputSection *isec, const ArenaVec<uint32_t> &rels);
  void redirectInParallel(LayoutCommand *isd,
                          MutableArrayRef<Candidates> cands);
  Thunk *makeThunk(const InputSection &isec, const BranchFixup &rel);
  void mergeThunks();
  ThunkSection *findThunkSec(ArrayRef<ThunkSection *> list, uint32_t type,
                             uint64_t src);
  ThunkKey getThunkKey(const BranchFixup &rel);
  ThunkSection *getISDThunkSec(OutputSection *os, InputSection *isec,
                               LayoutCommand *isd, const BranchFixup &rel,
                               uint64_t src);
  ThunkSection *getISThunkSec(InputSection *isec);
  void createInitialThunkSections();
  std::pair<Thunk *, bool> getThunk(InputSection *isec, const BranchFixup &rel,
                                    uint64_t src);
  ThunkSection *addThunkSection(OutputSection *os, LayoutCommand *isd,
                                uint64_t off, bool isPrefix = false);
  bool addSyntheticLandingPads();

  Ctx &ctx;

  // Record all the available Thunks for a (Symbol, addend) pair, where Symbol
  // is represented as a (section, offset) pair. There may be multiple
  // relocations sharing the same (section, offset + addend) pair. We may revert
  // a relocation back to its original non-Thunk target, and restore the
  // original addend, so we cannot fold offset + addend. A symbol without a
  // section, or in the PLT, is the key itself.
  DenseMap<ThunkKey, SmallVector<Thunk *, 0>> thunkedSymbols;

  // lld's InputSectionDescription::thunkSections.
  DenseMap<const LayoutCommand *, SmallVector<ThunkSection *, 0>> thunkSections;

  // Track InputSections that have an inline ThunkSection placed in front
  // an inline ThunkSection may have control fall through to the section below
  // so we need to make sure that there is only one of them.
  // The AArch64BTLandingPadThunk is an example of an inline ThunkSection.
  // In creation order.
  SmallVector<std::pair<InputSection *, ThunkSection *>, 0> thunkedSections;

  // Record landing pads, generated for a section + offset destination.
  // Landling pads are alternative entry points for destinations that need
  // to be reached via thunks that use indirect branches. A destination
  // needs at most one landing pad as that can be reused by all callers.
  DenseMap<ThunkKey, Thunk *> landingPadsBySectionAndAddend;

  // All the nonLandingPad thunks that have been created, in order of creation.
  std::vector<Thunk *> allThunks;

  // Per input command, the `near` sections of the last scanAll pass. The others
  // need no look until script->moved exceeds thunkSlack / 2: both ends move.
  DenseMap<const LayoutCommand *, SmallVector<InputSection *, 0>> nearSections;
  bool scanAll;

  // The number of completed passes of createThunks this permits us
  // to do one time initialization on Pass 0 and put a limit on the
  // number of times it can be called to prevent infinite loops.
  uint32_t pass = 0;
  std::atomic<bool> mergeErrorReported{false};
};
} // namespace lld::elf

#endif
