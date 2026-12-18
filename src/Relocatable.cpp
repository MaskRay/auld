//===- Relocatable.cpp - -r and --emit-relocs -----------------------------===//

// The relocation sections of the input are input sections, copied with their
// symbol indices translated through the output .symtab.

#include "Relocatable.h"
#include "InputFiles.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Support/Parallel.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "Thunks.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

bool elf::needsUsedSymbols(Ctx &ctx) {
  // Without .symtab filtering every symbol is kept anyway.
  return ctx.arg.copyRelocs &&
         (ctx.arg.discard != DiscardPolicy::None || ctx.arg.retainSymbols);
}

void elf::markUsedSymbols(InputSection &sec, bool globals) {
  if (!sec.relSecIdx)
    return;
  auto &f = *static_cast<ObjFile *>(sec.file);
  const uint32_t firstGlobal = f.getFirstGlobal();
  auto mark = [&](uint32_t symIdx) {
    symIdx = f.getSymbol(symIdx).index;
    if (symIdx < firstGlobal)
      f.setLocalFlags(symIdx, USED);
    else if (globals)
      f.getGlobalSymbols()[symIdx - firstGlobal]->setFlags(USED);
  };
  RelsOrRelas rels = sec.relsOrRelas();
  for (const Elf_Rel &r : rels.rels)
    mark(r.getSymbol());
  for (const Elf_Rela &r : rels.relas)
    mark(r.getSymbol());
  for (const Elf_Crel &r : rels.crels)
    mark(r.getSymbol());
}

void elf::markUsedSymbols(Ctx &ctx) {
  // --gc-sections marks while it visits relocations.
  if (ctx.arg.gcSections || !needsUsedSymbols(ctx))
    return;
  // Without --gc-sections only --retain-symbols-file reads a global's USED.
  const bool globals = ctx.arg.retainSymbols.has_value();
  parallelForEach(ctx, ctx.objectFiles, [&](ObjFile *f) {
    for (InputSection *sec : f->getSections())
      if (sec)
        markUsedSymbols(*sec, globals);
  });
}

void elf::addSectionSymbols(Ctx &ctx) {
  for (Command &cmd : ctx.sectionCommands) {
    OutputSection *osec = cmd.osec;
    if (!osec)
      continue;
    InputSection *isec = nullptr;
    // Iterate over all input sections and add a STT_SECTION symbol if any input
    // section may be a relocation target.
    for (LayoutCommand &lc : osec->commands) {
      if (!lc.isInput())
        continue;
      for (InputSection *s : lc.sections) {
        // Relocations are not using REL[A] section symbols.
        if (isStaticRelSecType(s->type))
          continue;

        // Unlike other synthetic sections, a merged section holds data of
        // input sections, which a relocation may point to.
        if (s->kind == InputSection::Synthetic && !(s->flags & SHF_MERGE))
          continue;

        isec = s;
        break;
      }
    }
    if (!isec)
      continue;

    // The symbol is relative to the output section, so that its st_value
    // equals the output section address.
    ctx.in.symTab->addSectionSymbol(
        makeDefined(isec->file, "", STB_LOCAL, /*stOther=*/0, STT_SECTION,
                    /*value=*/0, /*size=*/0, osec->anchor(false)),
        osec);
  }
}

// Calls fn(index) once per output section that holds a member of SHT_GROUP
// section `sec`: members may be combined or discarded.
template <class F>
static void forEachGroupMember(Ctx &ctx, InputSection &sec, F fn) {
  ArrayRef<uint8_t> data = sec.content();
  ArrayRef<InputSection *> sections = sec.file->getSections();
  SmallVector<uint32_t, 8> seen;
  for (size_t i = 4; i + 4 <= data.size(); i += 4) {
    uint32_t idx = read32le(data.data() + i);
    InputSection *s = idx < sections.size() ? sections[idx] : nullptr;
    OutputSection *osec = s ? getOutputSection(ctx, s) : nullptr;
    if (!osec || is_contained(seen, osec->sectionIndex))
      continue;
    seen.push_back(osec->sectionIndex);
    fn(osec->sectionIndex);
  }
}

void elf::finalizeShtGroup(Ctx &ctx, OutputSection &os, InputSection *section) {
  // sh_link field for SHT_GROUP sections should contain the section index of
  // the symbol table.
  if (ctx.in.symTab && ctx.in.symTab->parent)
    os.link = ctx.in.symTab->parent->sectionIndex;

  // A script can give an output section of other sections the type.
  if (!section || section->type != SHT_GROUP || !ctx.arg.relocatable)
    return;

  // sh_info then contain index of an entry in symbol table section which
  // provides signature of the section group.
  auto &f = *static_cast<ObjFile *>(section->file);
  os.info = f.symtabIndices[f.getSymbol(section->info()).index] &
            ~SymbolTableSection::sectionSymBit;

  // Some group members may be combined or discarded, so we need to compute the
  // new size. The content is rewritten by copyShtGroup.
  size_t n = 1;
  forEachGroupMember(ctx, *section, [&](uint32_t) { ++n; });
  os.setSize(n * sizeof(uint32_t));
}

// Copy SHT_GROUP section contents. Used only for the -r option.
static void copyShtGroup(Ctx &ctx, InputSection &sec, uint8_t *buf) {
  // The first entry is not a section number but a flag, in host order here.
  write32(ctx, buf, read32le(sec.content().data()));
  // Section numbers in an input object file differ from those in the output.
  forEachGroupMember(ctx, sec,
                     [&](uint32_t idx) { write32(ctx, buf += 4, idx); });
}

namespace {
// What a copied relocation needs to know of its symbol if that is a section
// symbol: the output has one per output section.
struct SectionSym {
  // False if the section was discarded: lld made the symbol Undefined.
  bool defined;
  InputSection *section;
  uint32_t discardedSecIdx;
};

// Where the relocations of a copied relocation section apply.
struct RelocatedSection {
  InputSection *sec;
  // The pieces of a non-empty .eh_frame are placed one by one.
  const EhInputSection *eh;
  uint64_t secVA;

  RelocatedSection(Ctx &ctx, InputSection &relSec)
      : sec(relSec.getRelocatedSection()),
        eh(sec->kind == InputSection::EHFrame && sec->size ? asEh(sec)
                                                           : nullptr),
        secVA(sec->kind == InputSection::EHFrame
                  ? ctx.in.ehFrame->parent->addr +
                        (eh ? ctx.in.ehFrame->outSecOff : 0)
                  : sec->getVA()) {}
  // r_offset is a virtual address; the output section VA is zero for -r.
  uint64_t getVA(uint64_t offset) const {
    return secVA + (eh ? eh->getParentOffset(offset) : offset);
  }
};
} // namespace

static SectionSym getSectionSym(const ObjFile &f, uint32_t symIdx) {
  if (symIdx < f.getFirstGlobal()) {
    SymbolRef ref{&f, symIdx};
    InputSection *section = ref.localSection();
    return {ref.isLocalDefined() && (!section || section->isLive()), section,
            f.getSectionIndex(ref.elfSym(), symIdx)};
  }
  const Symbol &sym = *f.getGlobalSymbols()[symIdx - f.getFirstGlobal()];
  return {sym.isDefined(), sym.getSection(), sym.getDiscardedSecIdx()};
}

// True for an output E::Rela, false for an E::Rel.
template <class OutTy>
constexpr bool outHasAddend = requires(OutTy r) { r.r_addend; };

// Writes a copied relocation to the output E::Rel or E::Rela at p, with the
// index of `symIdx` in the output .symtab. True for a defined section symbol.
template <class OutTy>
LLVM_ATTRIBUTE_ALWAYS_INLINE static bool
copyRelocation(Ctx &ctx, const InputSection &relSec, const InputSection *sec,
               OutTy *p, const ObjFile &f, uint32_t symIdx, uint32_t type,
               uint64_t offset, int64_t addend) {
  uint32_t index = f.symtabIndices[symIdx];
  p->r_offset = offset;
  if constexpr (outHasAddend<OutTy>)
    p->r_addend = addend;
  p->r_info = OutTy::info(
      uint64_t(index & ~SymbolTableSection::sectionSymBit) << 32 | type);
  if (LLVM_LIKELY(!(index & SymbolTableSection::sectionSymBit)))
    return false;

  // The output has one section symbol per section, so the addend changes:
  // here for Elf_Rela, in the section data for Elf_Rel (updateImplicitAddends).
  SectionSym sym = getSectionSym(f, symIdx);

  // A relocation that points to a discarded section becomes R_*_NONE:
  // without a warning in .eh_frame, .gcc_except_table and debug sections.
  if (!sym.defined) {
    StringRef name = sec->name();
    if (!isDebugSection(*sec) && name != ".eh_frame" &&
        name != ".gcc_except_table" && name != ".got2" && name != ".toc")
      Warn(ctx) << "relocation refers to a discarded section: "
                << f.getSectionName(f.getELFShdrs()[sym.discardedSecIdx])
                << "\n>>> referenced by "
                << relSec.getObjMsg(uint64_t(p->r_offset));
    p->r_info = 0;
    return false;
  }
  if constexpr (outHasAddend<OutTy>)
    if (sym.section)
      if (OutputSection *os = getOutputSection(ctx, sym.section))
        p->r_addend = getRelocSymVA(f, symIdx, addend) - os->addr;
  return true;
}

// --emit-relocs with --branch-to-branch or linker relaxation: lld copies the
// records of its scan, which a section that is not scanned does not have. The
// rest stays zero.
template <class OutTy>
static void copyScannedRelocations(Ctx &ctx, InputSection &relSec,
                                   InputSection *sec, uint8_t *buf) {
  auto &f = *static_cast<ObjFile *>(relSec.file);
  auto *p = reinterpret_cast<OutTy *>(buf);
  uint8_t *end = buf + relSec.size;
  if (sec->kind == InputSection::EHFrame) {
    // The scan recorded offsets in the output section, which lld maps like
    // offsets in the input section.
    auto *eh = asEh(sec);
    OffsetGetter getter(*eh);
    if (eh->isLive())
      for (const Elf_Rela &rel : ArrayRef(eh->rels, eh->numRels)) {
        if (rel.getType() == 0)
          continue;
        uint64_t offset = getter.get(ctx, rel.r_offset, false);
        if (offset == uint64_t(-1))
          continue;
        copyRelocation(ctx, relSec, sec, p++, f, rel.getSymbol(), rel.getType(),
                       ctx.in.ehFrame->getVA(eh->getParentOffset(offset)),
                       rel.r_addend);
      }
  } else if (sec->kind == InputSection::Regular && (sec->flags & SHF_ALLOC) &&
             sec->isLive()) {
    // lld's records have the addends of SHT_REL.
    ArrayRef<Elf_Rela> rels = getScannedRelas(*sec);
    // lld sorts the records by offset.
    SmallVector<uint32_t, 0> order;
    uint64_t prev = 0;
    bool sorted = true;
    for (uint32_t i = 0; i != rels.size(); ++i) {
      if (ctx.target->isDroppedByScan(*sec, rels.data(), i))
        continue;
      order.push_back(i);
      sorted &= prev <= rels[i].r_offset;
      prev = rels[i].r_offset;
    }
    if (!sorted)
      stable_sort(order, [&](uint32_t a, uint32_t b) {
        return rels[a].r_offset < rels[b].r_offset;
      });
    ArrayRef<BranchFixup> fixups = getBranchFixups(ctx, *sec);
    // lld appends a record, for which the relocation section has no room.
    if (!fixups.empty() && fixups.back().relIdx >= rels.size())
      ErrAlways(ctx) << "--emit-relocs with --branch-to-branch and an erratum "
                        "843419 patch of an instruction without a relocation"
                        " is not supported yet";
    const uint64_t secVA = sec->getVA();
    // Relaxation moved the relocations and changed their types.
    const RelaxAux *aux = f.relaxAux ? f.relaxAux[sec->shndx] : nullptr;
    if (aux && !aux->relaxed)
      aux = nullptr;
    for (uint32_t i : order) {
      const Elf_Rela &rel = rels[i];
      auto fx = std::partition_point(
          fixups.begin(), fixups.end(),
          [=](const BranchFixup &fx) { return fx.relIdx < i; });
      if (fx == fixups.end() || fx->relIdx != i) {
        const uint64_t offset = aux ? aux->getOffset(rels, i) : rel.r_offset;
        const uint32_t type =
            aux && aux->relocTypes[i] ? aux->relocTypes[i] : rel.getType();
        copyRelocation(ctx, relSec, sec, p++, f, rel.getSymbol(), type,
                       secVA + offset, rel.r_addend);
        continue;
      }
      const uint32_t type = fx->type ? fx->type : rel.getType();
      // lld's record of a relocation that --optimize-bb-jumps cancelled has
      // the offset 0.
      const uint64_t offset =
          secVA + (fx->type || fx->thunk ? uint64_t(rel.r_offset) : 0);
      // A thunk's or a patch's symbol; the addend of a branch to a thunk is
      // cleared.
      const Symbol *own = fx->thunk       ? fx->thunk
                          : fx->dest.file ? nullptr
                                          : fx->dest.sym;
      if (own) {
        p->r_offset = offset;
        if constexpr (outHasAddend<OutTy>)
          p->r_addend = fx->thunk ? 0 : fx->addend;
        p++->r_info = OutTy::info(
            uint64_t(ctx.in.symTab->getLateLocalIndex(own)) << 32 | type);
      } else {
        copyRelocation(ctx, relSec, sec, p++, *fx->dest.file, fx->dest.symIdx,
                       type, offset, fx->addend);
      }
    }
  }
  memset(p, 0, end - reinterpret_cast<uint8_t *>(p));
}

// lld's InputSection::copyRelocations: each relocation gets its symbol's
// index in the output .symtab and its offset in the output. RelTy is the
// record read (Elf_Rel or Elf_Rela), OutTy the one written.
template <class RelTy, class OutTy>
static void copyRelocations(Ctx &ctx, InputSection &relSec, uint8_t *buf) {
  auto &f = *static_cast<ObjFile *>(relSec.file);
  const RelocatedSection target(ctx, relSec);
  InputSection *sec = target.sec;
  // On RISC-V, relaxation might change relocations: copy the scanned ones,
  // which relaxation updated.
  const bool linkerRelax = ctx.arg.relax && ctx.arg.emachine == EM_RISCV;
  if (LLVM_UNLIKELY((ctx.arg.branchToBranch || linkerRelax) &&
                    !ctx.arg.relocatable))
    return copyScannedRelocations<OutTy>(ctx, relSec, sec, buf);
  ArrayRef<uint8_t> data = relSec.rawContent(); // the converted records
  auto *rels = reinterpret_cast<const RelTy *>(data.data());
  const size_t num = data.size() / sizeof(RelTy);
  auto *p = reinterpret_cast<OutTy *>(buf);
  // PPC32: the .got2 of the file, which r30 may point into.
  const InputSection *got2 = LLVM_UNLIKELY(ctx.arg.emachine == EM_PPC)
                                 ? getPPC32Got2(ctx, &f)
                                 : nullptr;

  for (size_t i = 0; i != num; ++i, ++p) {
    const RelTy &rel = rels[i];
    int64_t addend = 0;
    if constexpr (std::is_same_v<RelTy, Elf_Rela>)
      addend = rel.r_addend;
    const uint32_t symIdx = f.getSymbol(rel.getSymbol()).index;
    const bool sectionSym =
        copyRelocation(ctx, relSec, sec, p, f, symIdx, rel.getType(),
                       target.getVA(rel.r_offset), addend);
    // Similar to R_MIPS_GPREL{16,32}. If the addend of R_PPC_PLTREL24
    // indicates that r30 is relative to the input section .got2
    // (r_addend>=0x8000), after linking, r30 should be relative to the output
    // section .got2 . To compensate for the shift, adjust r_addend by
    // ppc32Got->outSecOff.
    if constexpr (outHasAddend<OutTy>)
      if (LLVM_UNLIKELY(got2) && rel.getType() == R_PPC_PLTREL24 &&
          addend >= 0x8000 &&
          !(f.symtabIndices[symIdx] & SymbolTableSection::sectionSymBit))
        p->r_addend = addend + got2->outSecOff;
    // lld reads the addend here: the error for a REL type without one.
    if constexpr (std::is_same_v<RelTy, Elf_Rel>)
      if (sectionSym)
        ctx.target->getImplicitAddend(sec->content(), rel.r_offset,
                                      rel.getType());
  }
  if constexpr (outHasAddend<OutTy>)
    if (LLVM_UNLIKELY(ctx.synthesizedRelocs))
      if (auto it = ctx.synthesizedRelocs->map.find(&relSec);
          it != ctx.synthesizedRelocs->map.end())
        for (const Elf_Rela &rel : it->second.relas) {
          p->r_offset = target.getVA(rel.r_offset);
          p->r_addend = rel.r_addend;
          p++->r_info = OutTy::info(rel.r_info);
        }
}

void elf::updateImplicitAddends(Ctx &ctx, InputSection &sec, uint8_t *buf) {
  auto &f = *static_cast<ObjFile *>(sec.file);
  if (!f.hasRelSections)
    return;
  // lld queues the relocations while it copies the relocation section.
  const InputSection *relSec = f.getSections()[sec.relSecIdx];
  if (!relSec || relSec == ctx.discardedSec || !relSec->isLive() ||
      !relSec->parent || relSec->type != SHT_REL)
    return;
  const uint32_t *indices = f.symtabIndices;
  const uint8_t *data = sec.content().data();
  for (const Elf_Rel &r : sec.relsOrRelas().rels) {
    const uint32_t symIdx = f.getSymbol(r.getSymbol()).index;
    const uint32_t type = r.getType();
    // R_*_NONE is 0 on every target.
    if (!(indices[symIdx] & SymbolTableSection::sectionSymBit) || type == 0 ||
        !getSectionSym(f, symIdx).defined)
      continue;
    int64_t addend = 0;
    // Reported when the relocation was copied; the type may be unknown.
    if (!ctx.target->readImplicitAddend(data + r.r_offset, type, addend))
      continue;
    ctx.target->relocateAbs({sec, r.r_offset, type, symIdx}, buf + r.r_offset,
                            getRelocSymVA(f, symIdx, addend));
  }
}

namespace {
// lld's encodeOneCrel: appends records to the body of an output SHT_CREL.
struct CrelEncoder {
  Ctx &ctx;
  SmallVector<uint8_t, 0> body;
  elf::Elf_Crel out{};
  // ELF32: offsets and addends are 32-bit words.
  const bool is32 = !ctx.arg.is64;

  void encode(const ObjFile &f, uint64_t offset, uint32_t symIdx, uint32_t type,
              uint64_t addend) {
    if (is32)
      offset = uint32_t(offset);
    const uint64_t deltaOffset =
        is32 ? uint32_t(offset - out.r_offset) : offset - out.r_offset;
    out.r_offset = offset;
    const uint32_t index = f.symtabIndices[symIdx];
    int64_t symidx = index & ~SymbolTableSection::sectionSymBit;
    if (index & SymbolTableSection::sectionSymBit) {
      SectionSym sym = getSectionSym(f, symIdx);
      if (sym.defined) {
        if (sym.section)
          if (OutputSection *os = getOutputSection(ctx, sym.section))
            addend = getRelocSymVA(f, symIdx, addend) - os->addr;
      } else {
        // Encode R_*_NONE(symidx=0).
        symidx = type = addend = 0;
      }
    }
    if (is32)
      addend = uint32_t(addend);

    // Similar to llvm::ELF::encodeCrel.
    uint8_t buf[40], *p = buf;
    uint8_t b = deltaOffset * 8 + (out.r_symidx != symidx) +
                (out.r_type != type ? 2 : 0) +
                (uint64_t(out.r_addend) != addend ? 4 : 0);
    if (deltaOffset < 0x10) {
      *p++ = b;
    } else {
      *p++ = b | 0x80;
      p += encodeULEB128(deltaOffset >> 4, p);
    }
    if (b & 1) {
      p += encodeSLEB128(static_cast<int32_t>(symidx - out.r_symidx), p);
      out.r_symidx = symidx;
    }
    if (b & 2) {
      p += encodeSLEB128(static_cast<int32_t>(type - out.r_type), p);
      out.r_type = type;
    }
    if (b & 4) {
      p += encodeSLEB128(is32 ? int64_t(int32_t(addend - out.r_addend))
                              : int64_t(addend - out.r_addend),
                         p);
      out.r_addend = addend;
    }
    body.append(buf, p);
  }
};
} // namespace

// lld's OutputSection::finalizeNonAllocCrel: input CREL sections are decoded
// while REL[A] need to be converted.
void elf::finalizeNonAllocCrel(Ctx &ctx, OutputSection &os) {
  CrelEncoder enc{ctx};
  uint64_t totalCount = 0;
  for (InputSection *relSec : os.getInputSections()) {
    auto &f = *static_cast<ObjFile *>(relSec->file);
    const RelocatedSection target(ctx, *relSec);
    ArrayRef<uint8_t> data = relSec->rawContent();
    if (relSec->type == SHT_CREL) {
      RelocsCrel entries(data.data(), !ctx.arg.is64);
      totalCount += entries.size();
      for (const Elf_Crel &r : entries)
        enc.encode(f, target.getVA(r.r_offset), f.getSymbol(r.r_symidx).index,
                   r.r_type, r.r_addend);
      if (LLVM_UNLIKELY(ctx.synthesizedRelocs))
        if (auto it = ctx.synthesizedRelocs->map.find(relSec);
            it != ctx.synthesizedRelocs->map.end()) {
          totalCount += it->second.relas.size();
          for (const Elf_Rela &r : it->second.relas)
            enc.encode(f, target.getVA(r.r_offset), 0, r.getType(), r.r_addend);
        }
      continue;
    }

    // Convert REL[A] to CREL.
    if (relSec->type == SHT_REL) {
      // REL conversion is complex and unsupported yet.
      Err(ctx) << relSec << ": REL cannot be converted to CREL";
      continue;
    }
    ArrayRef<Elf_Rela> rels(reinterpret_cast<const Elf_Rela *>(data.data()),
                            data.size() / sizeof(Elf_Rela));
    totalCount += rels.size();
    for (const Elf_Rela &r : rels)
      enc.encode(f, target.getVA(r.r_offset), f.getSymbol(r.getSymbol()).index,
                 r.getType(), r.r_addend);
  }

  const uint64_t hdr = totalCount * 8 + 4;
  const unsigned hdrSize = getULEB128Size(hdr);
  auto *buf = allocN<uint8_t>(hdrSize + enc.body.size());
  encodeULEB128(hdr, buf);
  if (!enc.body.empty())
    memcpy(buf + hdrSize, enc.body.data(), enc.body.size());
  os.crel = {buf, hdrSize + enc.body.size()};
  os.setSize(os.crel.size());
}

bool elf::writeRelocatableSection(Ctx &ctx, InputSection &sec, uint8_t *buf) {
  // If -r or --emit-relocs is given, then an InputSection may be a relocation
  // section.
  if (sec.type == SHT_RELA && sec.shndx) {
    invokeOnKind(ctx.arg.ekind, [&](auto e) {
      copyRelocations<Elf_Rela, typename decltype(e)::Rela>(ctx, sec, buf);
    });
    return true;
  }
  if (sec.type == SHT_REL && sec.shndx) {
    invokeOnKind(ctx.arg.ekind, [&](auto e) {
      copyRelocations<Elf_Rel, typename decltype(e)::Rel>(ctx, sec, buf);
    });
    return true;
  }
  // If -r is given, we may have a SHT_GROUP section.
  if (sec.type == SHT_GROUP) {
    copyShtGroup(ctx, sec, buf);
    return true;
  }
  return false;
}
