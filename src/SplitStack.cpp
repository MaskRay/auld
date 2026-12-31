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

// If a function compiled for split stack calls a function not
// compiled for split stack, then the caller needs its prologue
// adjusted to ensure that the called function will have enough stack
// available. Find those functions, and adjust their prologues.
void elf::adjustSplitStackFunctionPrologues(
    Ctx &ctx, InputSection &sec, uint8_t *buf, uint8_t *end,
    SmallVector<BranchFixup, 0> &fixups) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  // The functions whose prologue was looked at.
  SmallVector<SymRef, 0> functions;
  auto inFunctions = [&](uint64_t offset) {
    return any_of(functions, [&](const SymRef &fn) {
      return offset - fn.getValue() < fn.getSize();
    });
  };
  SmallVector<BranchFixup, 0> morestackCalls;

  ArrayRef<Elf_Rela> rels;
  if (sec.kind == InputSection::Regular && sec.relSecIdx &&
      (sec.flags & SHF_ALLOC))
    rels = getRelas(sec);
  for (uint32_t i = 0; i != rels.size(); ++i) {
    if (ctx.target->isDroppedByScan(sec, rels.data(), i))
      continue;
    const Elf_Rela &r = rels[i];
    // lld's record: the input's, or as an earlier pass left it.
    BranchFixup rel{i, r.getType(), r.r_offset, SymRef(f, r.getSymbol()),
                    r.r_addend};
    if (const BranchFixup *fx = findFixup(fixups, i); fx && !fx->thunk) {
      rel.dest = fx->dest;
      rel.addend = fx->addend;
      // A cancelled record has the offset 0.
      rel.offset = fx->offset;
      rel.got = fx->got;
    }

    // Ignore calls into the split-stack api.
    StringRef name = rel.dest.getName();
    if (name.starts_with("__morestack")) {
      if (name == "__morestack")
        morestackCalls.push_back(rel);
      continue;
    }

    // A relocation to non-function isn't relevant. Sometimes
    // __morestack is not marked as a function, so this check comes
    // after the name check.
    if (rel.dest.getType() != STT_FUNC)
      continue;

    // If the callee's-file was compiled with split stack, nothing to do.  In
    // this context, a "Defined" symbol is one "defined by the binary currently
    // being produced". So an "undefined" symbol might be provided by a shared
    // library. It is not possible to tell how such symbols were compiled, so be
    // conservative.
    if (InputSection *isec = rel.dest.getSection()) {
      const InputFile *file = isec->file;
      if (!file || (file->kind() == InputFile::ObjKind &&
                    static_cast<const ObjFile *>(file)->splitStack))
        continue;
    }

    if (inFunctions(rel.offset))
      continue;

    if (SymRef fn = sec.getEnclosingFunction(rel.offset)) {
      functions.push_back(fn);
      if (ctx.target->adjustPrologueForCrossSplitStack(buf + fn.getValue(), end,
                                                       fn.getStOther()))
        continue;
      if (!f.someNoSplitStack)
        Err(ctx)
            << &sec << ": " << fn.getName() << " (with -fsplit-stack) calls "
            << name
            << " (without -fsplit-stack), but couldn't adjust its prologue";
    }
  }

  // If the target adjusted a function's prologue, all calls to
  // __morestack inside that function should be switched to
  // __morestack_non_split.
  if (!ctx.target->needsMoreStackNonSplit)
    return;
  Symbol *moreStackNonSplit = ctx.symtab->find("__morestack_non_split");
  if (!moreStackNonSplit) {
    ErrAlways(ctx) << "mixing split-stack objects requires a definition of "
                      "__morestack_non_split";
    return;
  }
  for (BranchFixup &call : morestackCalls) {
    if (!inFunctions(call.offset))
      continue;
    // lld keeps the record's expression: a PLT entry if and only if
    // __morestack had one.
    call.plt = call.dest.isInPlt(ctx);
    call.direct = !call.plt;
    call.dest = moreStackNonSplit;
    setFixup(fixups, call);
  }
}
