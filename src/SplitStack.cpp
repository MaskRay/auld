//===- SplitStack.cpp - -fsplit-stack callers of other code ---------------===//

// lld/ELF/InputSection.cpp's adjustSplitStackFunctionPrologues: it runs when
// a section is written, on the bytes in the output.

#include "InputFiles.h"
#include "Relocations.h"
#include "SymbolTable.h"
#include "Target.h"
#include "Thunks.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// A function whose prologue was looked at: [value, value + size).
struct Prologue {
  uint64_t value, size;
};
} // namespace

// For each function-defining prologue, find any calls to __morestack,
// and replace them with calls to __morestack_non_split.
static void switchMorestackCallsToMorestackNonSplit(
    Ctx &ctx, SmallVector<Prologue, 0> &functions,
    SmallVector<BranchFixup, 0> &morestackCalls,
    SmallVector<BranchFixup, 0> &fixups) {
  // If the target adjusted a function's prologue, all calls to
  // __morestack inside that function should be switched to
  // __morestack_non_split.
  Symbol *moreStackNonSplit = ctx.symtab->find("__morestack_non_split");
  if (!moreStackNonSplit) {
    ErrAlways(ctx) << "mixing split-stack objects requires a definition of "
                      "__morestack_non_split";
    return;
  }

  // Sort both collections to compare addresses efficiently.
  std::sort(morestackCalls.begin(), morestackCalls.end(),
            [](const BranchFixup &l, const BranchFixup &r) {
              return l.offset < r.offset;
            });
  std::sort(
      functions.begin(), functions.end(),
      [](const Prologue &l, const Prologue &r) { return l.value < r.value; });

  auto it = morestackCalls.begin();
  for (const Prologue &f : functions) {
    // Find the first call to __morestack within the function.
    while (it != morestackCalls.end() && it->offset < f.value)
      ++it;
    // Adjust all calls inside the function.
    while (it != morestackCalls.end() && it->offset < f.value + f.size) {
      // lld keeps the record's expression: a PLT entry if and only if
      // __morestack had one.
      it->plt = isInPlt(ctx, it->dest);
      it->direct = !it->plt;
      it->dest = {moreStackNonSplit};
      auto pos = std::partition_point(
          fixups.begin(), fixups.end(),
          [&](const BranchFixup &fx) { return fx.relIdx < it->relIdx; });
      if (pos != fixups.end() && pos->relIdx == it->relIdx)
        *pos = *it;
      else
        fixups.insert(pos, *it);
      ++it;
    }
  }
}

// If a function compiled for split stack calls a function not
// compiled for split stack, then the caller needs its prologue
// adjusted to ensure that the called function will have enough stack
// available. Find those functions, and adjust their prologues.
void elf::adjustSplitStackFunctionPrologues(
    Ctx &ctx, InputSection &sec, uint8_t *buf, uint8_t *end,
    SmallVector<BranchFixup, 0> &fixups) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  SmallVector<Prologue, 0> prologues;
  SmallVector<BranchFixup, 0> morestackCalls;

  // The relocations that lld's scan recorded, in its order: by offset under
  // --branch-to-branch.
  ArrayRef<Elf_Rela> rels;
  if (sec.kind == InputSection::Regular && sec.relSecIdx &&
      (sec.flags & SHF_ALLOC))
    rels = getRelas(sec);
  SmallVector<uint32_t, 0> order;
  for (uint32_t i = 0; i != rels.size(); ++i)
    if (!ctx.target->isDroppedByScan(sec, rels.data(), i))
      order.push_back(i);
  if (ctx.arg.branchToBranch)
    stable_sort(order, [&](uint32_t a, uint32_t b) {
      return rels[a].r_offset < rels[b].r_offset;
    });

  for (uint32_t i : order) {
    const Elf_Rela &r = rels[i];
    uint32_t symIdx = r.getSymbol();
    // lld's record: the input's, or as an earlier pass left it.
    BranchFixup rel{
        i, r.getType(), r.r_offset, {nullptr, &f, symIdx}, r.r_addend};
    if (symIdx >= f.getFirstGlobal())
      rel.dest.sym = f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
    auto fx = std::partition_point(
        fixups.begin(), fixups.end(),
        [=](const BranchFixup &fx) { return fx.relIdx < i; });
    if (fx != fixups.end() && fx->relIdx == i && !fx->thunk) {
      rel.dest = fx->dest;
      rel.addend = fx->addend;
      // A cancelled record has the offset 0.
      rel.offset = fx->offset;
    }

    // Ignore calls into the split-stack api.
    StringRef name = getName(rel.dest);
    if (name.starts_with("__morestack")) {
      if (name == "__morestack")
        morestackCalls.push_back(rel);
      continue;
    }

    // A relocation to non-function isn't relevant. Sometimes
    // __morestack is not marked as a function, so this check comes
    // after the name check.
    const Symbol *sym = rel.dest.sym;
    SymbolRef local{rel.dest.file, rel.dest.symIdx};
    if ((sym ? sym->type : local.elfSym().getType()) != STT_FUNC)
      continue;

    // If the callee's-file was compiled with split stack, nothing to do.  In
    // this context, a "Defined" symbol is one "defined by the binary currently
    // being produced". So an "undefined" symbol might be provided by a shared
    // library. It is not possible to tell how such symbols were compiled, so be
    // conservative.
    if (InputSection *isec = getSectionAndValue(rel.dest).first) {
      const InputFile *file = isec->file;
      if (!file || (file->kind() == InputFile::ObjKind &&
                    static_cast<const ObjFile *>(file)->splitStack))
        continue;
    }

    if (any_of(prologues, [&](const Prologue &p) {
          return p.value <= rel.offset && rel.offset < p.value + p.size;
        }))
      continue;

    if (SymbolRef fn = sec.getEnclosingFunction(rel.offset)) {
      const Elf_Sym &es = fn.elfSym();
      Prologue p{es.st_value, es.st_size};
      uint8_t stOther = es.st_other;
      if (!fn.isLocal()) {
        const Symbol &d = fn.global();
        p = {d.value, d.size};
        stOther = d.stOther;
      }
      prologues.push_back(p);
      if (ctx.target->adjustPrologueForCrossSplitStack(buf + p.value, end,
                                                       stOther))
        continue;
      if (!f.someNoSplitStack)
        Err(ctx)
            << &sec << ": "
            << (fn.isLocal() ? fn.localName() : fn.global().getName())
            << " (with -fsplit-stack) calls " << name
            << " (without -fsplit-stack), but couldn't adjust its prologue";
    }
  }

  if (ctx.target->needsMoreStackNonSplit)
    switchMorestackCallsToMorestackNonSplit(ctx, prologues, morestackCalls,
                                            fixups);
}
