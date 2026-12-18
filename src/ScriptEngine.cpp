//===- ScriptEngine.cpp - the layout part of lld/ELF/LinkerScript.cpp ----===//

// Executes the parsed script: symbol assignments, output section
// descriptions, address assignment. LinkerScript.cpp has the expressions.

#include "InputFiles.h"
#include "LinkerScript.h"
#include "Memtag.h"
#include "OutputSections.h"
#include "Relocations.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "Writer.h"

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// The answers of the layout: lld's LinkerScript members that expressions read.
struct LayoutContext final : ExprContext {
  LayoutContext(Ctx &ctx, LinkerScript &script, LinkerScript::AddressState *&st)
      : ExprContext(ctx), script(script), state(st) {}

  uint64_t getDot() override { return script.getDot(); }
  ExprValue getSymbolValue(StringRef name, StringRef loc) override {
    if (name != ".")
      return getDefinedValue(name, loc);
    if (state)
      return {state->outSec->anchor(false), false,
              script.getDot() - state->outSec->addr, loc};
    ErrAlways(ctx) << loc << ": unable to get location counter value";
    return 0;
  }
  ExprValue getAddr(const OutputSectionDesc &osd, StringRef loc) override {
    return {script.getOutputSection(osd)->anchor(false), false, 0, loc};
  }
  uint64_t getLMA(const OutputSectionDesc &osd) override {
    return script.getOutputSection(osd)->getLMA();
  }
  uint64_t getSize(const OutputSectionDesc &osd) override {
    return script.getOutputSection(osd)->size();
  }
  uint64_t getAlignment(const OutputSectionDesc &osd) override {
    return script.getOutputSection(osd)->addralign;
  }
  uint64_t getHeaderSize() override { return elf::getHeaderSize(ctx); }

  LinkerScript &script;
  LinkerScript::AddressState *&state;
};
} // namespace

void LinkerScript::initEngine() {
  exprCtx = make<LayoutContext>(ctx, *this, state);
  active = hasSectionsCommand || !sectionCommands.empty() ||
           !memoryRegions.empty() || !phdrsCommands.empty() ||
           !insertCommands.empty() || !overwriteSections.empty() ||
           !noCrossRefs.empty();
}

OutputSection *LinkerScript::getOutputSection(const OutputSectionDesc &osd) {
  if (!osd.osec) {
    auto *os = make<OutputSection>(ctx, osd.name, osd.type, 0);
    os->desc = &osd;
    os->typeIsSet = osd.typeIsSet;
    os->nonAlloc = osd.nonAlloc;
    os->relro = osd.relro;
    os->phdrs = {osd.phdrs.data, osd.phdrs.size};
    const_cast<OutputSectionDesc &>(osd).osec = os;
  }
  return osd.osec;
}

// Process INSERT [AFTER|BEFORE] commands. For each command, we move the
// specified output section to the designated place.
void LinkerScript::processInsertCommands() {
  SmallVector<Command, 0> moves;
  auto find = [&](StringRef name) {
    return std::find_if(
        ctx.sectionCommands.begin(), ctx.sectionCommands.end(),
        [&](const Command &c) { return c.osec && c.osec->name == name; });
  };
  for (const InsertCommand &cmd : insertCommands) {
    if (ctx.arg.enableNonContiguousRegions)
      ErrAlways(ctx)
          << "INSERT cannot be used with --enable-non-contiguous-regions";

    for (StringRef name : cmd.names) {
      // If base is empty, it may have been discarded by
      // adjustOutputSections(). We do not handle such output sections.
      auto from = find(name);
      if (from == ctx.sectionCommands.end())
        continue;
      moves.push_back(*from);
      ctx.sectionCommands.erase(from);
    }

    auto insertPos = find(cmd.where);
    if (insertPos == ctx.sectionCommands.end()) {
      ErrAlways(ctx) << "unable to insert " << cmd.names[0]
                     << (cmd.isAfter ? " after " : " before ") << cmd.where;
    } else {
      if (cmd.isAfter)
        ++insertPos;
      ctx.sectionCommands.insert(insertPos, moves.begin(), moves.end());
    }
    moves.clear();
  }
}

void LinkerScript::diagnoseOrphanHandling() const {
  TimeTraceScope timeScope("Diagnose orphan sections");
  if (ctx.arg.orphanHandling == OrphanHandlingPolicy::Place ||
      !hasSectionsCommand)
    return;
  DenseSet<const InputSection *> synthetic;
  for (SyntheticSection *sec : ctx.syntheticSections)
    synthetic.insert(sec);
  // The leading sections are never removed.
  for (SyntheticSection *sec : ctx.leadingSections)
    synthetic.insert(sec);
  for (const InputSection *sec : orphanSections) {
    // .relro_padding is inserted before DATA_SEGMENT_RELRO_END, if present,
    // automatically. The section is not supposed to be specified by scripts.
    if (sec == ctx.in.relroPadding)
      continue;
    // A synthetic section that turned out to be unused is gone.
    if (sec->kind == InputSection::Synthetic && !synthetic.count(sec))
      continue;
    // Input SHT_REL[A] retained by --emit-relocs are ignored by
    // computeInputSections(). Don't warn/error.
    if (sec->isDirect() && sec->getRelocatedSection())
      continue;

    StringRef name = getOutputSectionName(ctx, sec);
    if (ctx.arg.orphanHandling == OrphanHandlingPolicy::Error)
      ErrAlways(ctx) << sec << " is being placed in '" << name << "'";
    else
      Warn(ctx) << sec << " is being placed in '" << name << "'";
  }
}

// This function searches for a memory region to place the given output
// section in. If found, a pointer to the appropriate memory region is
// returned in the first member of the pair. Otherwise, a nullptr is returned.
// The second member of the pair is a hint that should be passed to the
// subsequent call of this method.
std::pair<MemoryRegion *, MemoryRegion *>
LinkerScript::findMemoryRegion(OutputSection *sec, MemoryRegion *hint) {
  StringRef memoryRegionName = sec->desc ? sec->desc->memoryRegionName : "";
  // Non-allocatable sections are not part of the process image.
  if (!(sec->flags & SHF_ALLOC)) {
    bool hasInputOrByteCommand = sec->hasInputSections;
    for (const LayoutCommand &lc : sec->commands)
      hasInputOrByteCommand |= lc.ast && isa<ByteCommand>(lc.ast);
    if (!memoryRegionName.empty() && hasInputOrByteCommand)
      Warn(ctx)
          << "ignoring memory region assignment for non-allocatable section '"
          << sec->name << "'";
    return {nullptr, nullptr};
  }

  // If a memory region name was specified in the output section command,
  // then try to find that region first.
  if (!memoryRegionName.empty()) {
    if (MemoryRegion *m = memoryRegions.lookup(memoryRegionName))
      return {m, m};
    ErrAlways(ctx) << "memory region '" << memoryRegionName << "' not declared";
    return {nullptr, nullptr};
  }

  // If at least one memory region is defined, all sections must
  // belong to some memory region. Otherwise, we don't need to do
  // anything for memory regions.
  if (memoryRegions.empty())
    return {nullptr, nullptr};

  // An orphan section should continue the previous memory region.
  if (sec->sectionIndex == UINT32_MAX && hint)
    return {hint, hint};

  // See if a region can be found by matching section flags.
  for (auto &pair : memoryRegions) {
    MemoryRegion *m = pair.second;
    if (m->compatibleWith(sec->flags))
      return {m, nullptr};
  }

  // Otherwise, no suitable region was found.
  ErrAlways(ctx) << "no memory region specified for section '" << sec->name
                 << "'";
  return {nullptr, nullptr};
}

bool LinkerScript::isDiscardable(const OutputSection &sec) const {
  if (sec.name == "/DISCARD/")
    return true;

  // We do not want to remove OutputSections with expressions that reference
  // symbols even if the OutputSection is empty. We want to ensure that the
  // expressions can be evaluated and report an error if they cannot.
  if (sec.desc && sec.desc->expressionsUseSymbols)
    return false;

  // OutputSections may be referenced by name in ADDR and LOADADDR expressions,
  // as an empty Section can has a valid VMA and LMA we keep the OutputSection
  // to maintain the integrity of the other Expression.
  if (sec.usedInExpression || (sec.desc && sec.desc->usedInExpression))
    return false;

  for (const LayoutCommand &lc : sec.commands) {
    if (lc.isInput())
      continue;
    // Don't create empty output sections just for unreferenced PROVIDE
    // symbols.
    auto *assign = dyn_cast<SymbolAssignment>(lc.ast);
    if (!assign || assign->name == "." || assign->sym)
      return false;
  }
  return true;
}

void LinkerScript::maybePropagatePhdrs(OutputSection &sec,
                                       ArrayRef<StringRef> &phdrs) {
  if (sec.phdrs.empty()) {
    // To match the bfd linker script behaviour, only propagate program
    // headers to sections that are allocated.
    if (sec.flags & SHF_ALLOC)
      sec.phdrs = phdrs;
  } else {
    phdrs = sec.phdrs;
  }
}

void LinkerScript::adjustSectionsAfterSorting() {
  // Try and find an appropriate memory region to assign offsets in.
  MemoryRegion *hint = nullptr;
  for (Command &cmd : ctx.sectionCommands) {
    OutputSection *sec = cmd.osec;
    if (!sec)
      continue;
    if (sec->desc && !sec->desc->lmaRegionName.empty()) {
      if (MemoryRegion *m = memoryRegions.lookup(sec->desc->lmaRegionName))
        sec->lmaRegion = m;
      else
        ErrAlways(ctx) << "memory region '" << sec->desc->lmaRegionName
                       << "' not declared";
    }
    std::tie(sec->memRegion, hint) = findMemoryRegion(sec, hint);
  }

  // If output section command doesn't specify any segments,
  // and we haven't previously assigned any section to segment,
  // then we simply assign section to the very first load segment.
  // Below is an example of such linker script:
  // PHDRS { seg PT_LOAD; }
  // SECTIONS { .aaa : { *(.aaa) } }
  ArrayRef<StringRef> defPhdrs;
  for (const PhdrsCommand &cmd : phdrsCommands)
    if (cmd.type == PT_LOAD) {
      defPhdrs = {&cmd.name, 1};
      break;
    }

  // Walk the commands and propagate the program headers to commands that don't
  // explicitly specify them.
  for (Command &cmd : ctx.sectionCommands)
    if (cmd.osec)
      maybePropagatePhdrs(*cmd.osec, defPhdrs);
}

static OutputSection *findFirstSection(Ctx &ctx, PhdrEntry *load) {
  for (OutputSection *sec : ctx.outputSections)
    if (sec->ptLoad == load)
      return sec;
  return nullptr;
}

// When the SECTIONS command is used, try to find an address for the file and
// program headers output sections, which can be added to the first PT_LOAD
// segment when program headers are created.
//
// We check if the headers fit below the first allocated section. If there isn't
// enough space for these sections, we'll remove them from the PT_LOAD segment,
// and we'll also remove the PT_PHDR segment.
void LinkerScript::allocateHeaders(
    SmallVector<std::unique_ptr<PhdrEntry>, 0> &phdrs) {
  uint64_t min = std::numeric_limits<uint64_t>::max();
  for (OutputSection *sec : ctx.outputSections)
    if (sec->flags & SHF_ALLOC)
      min = std::min<uint64_t>(min, sec->addr);

  auto it = std::find_if(phdrs.begin(), phdrs.end(),
                         [](auto &e) { return e->p_type == PT_LOAD; });
  if (it == phdrs.end())
    return;
  PhdrEntry *firstPTLoad = it->get();

  bool hasExplicitHeaders = false;
  for (const PhdrsCommand &cmd : phdrsCommands)
    hasExplicitHeaders |= cmd.hasPhdrs || cmd.hasFilehdr;
  bool paged = !ctx.arg.omagic && !ctx.arg.nmagic;
  uint64_t headerSize = getHeaderSize(ctx);

  uint64_t base = 0;
  // If SECTIONS is present and the linkerscript is not explicit about program
  // headers, only allocate program headers if that would not add a page.
  if (hasSectionsCommand && !hasExplicitHeaders)
    base = alignDown(min, ctx.arg.maxPageSize);
  if ((paged || hasExplicitHeaders) && headerSize <= min - base) {
    min = alignDown(min - headerSize, ctx.arg.maxPageSize);
    ctx.out.elfHeader->addr = min;
    ctx.out.programHeaders->addr = min + ctx.out.elfHeader->size();
    return;
  }

  // Error if we were explicitly asked to allocate headers.
  if (hasExplicitHeaders)
    ErrAlways(ctx) << "could not allocate headers";

  ctx.out.elfHeader->ptLoad = nullptr;
  ctx.out.programHeaders->ptLoad = nullptr;
  firstPTLoad->firstSec = findFirstSection(ctx, firstPTLoad);

  elf::erase_if(phdrs, [](auto &e) { return e->p_type == PT_PHDR; });
}

void LinkerScript::adoptOrphan(OutputSection *os) {
  auto it = nameToOutputSection.find(os->name);
  if (it == nameToOutputSection.end() || !it->second->location.empty())
    return;
  OutputSectionDesc *osd = it->second;
  osd->location = "<internal>";
  osd->osec = os;
  os->desc = osd;
}

void LinkerScript::expandMemoryRegions(uint64_t size) {
  if (state->memRegion)
    state->memRegion->curPos += size;
  // Only expand the LMARegion if it is different from memRegion.
  if (state->lmaRegion && state->memRegion != state->lmaRegion)
    state->lmaRegion->curPos += size;
}

void LinkerScript::expandOutputSection(uint64_t size) {
  OutputSection *sec = state->outSec;
  sec->setSize(sec->size() + size);
  uint64_t regionSize = size;
  if (sec->desc && sec->desc->inOverlay) {
    // Expand the overlay if necessary, and expand the region by the
    // corresponding amount.
    if (sec->size() > state->overlaySize) {
      regionSize = sec->size() - state->overlaySize;
      state->overlaySize = sec->size();
    } else {
      regionSize = 0;
    }
  }
  expandMemoryRegions(regionSize);
}

void LinkerScript::setDot(uint64_t val, StringRef loc, bool inSec) {
  // If val is smaller and we are in an output section, record the error and
  // report it if this is the last assignAddresses iteration. dot may be smaller
  // if there is another assignAddresses iteration.
  if (val < dot && inSec) {
    recordError(loc + ": unable to move location counter (0x" +
                utohexstr(dot, true) + ") backward to 0x" +
                utohexstr(val, true) + " for section '" + state->outSec->name +
                "'");
  }

  // Update to location counter means update to section size.
  if (inSec)
    expandOutputSection(val - dot);

  dot = val;
}

// Used for handling linker symbol assignments, for both finalizing
// their values and doing early declarations. Returns true if symbol
// should be defined from linker script.
static bool shouldDefineSym(Ctx &ctx, SymbolAssignment *cmd) {
  if (cmd->name == ".")
    return false;

  return !cmd->provide || ctx.script->shouldAddProvideSym(cmd->name);
}

// Called by processSymbolAssignments() to assign definitions to
// linker-script-defined symbols.
void LinkerScript::addSymbol(SymbolAssignment *cmd) {
  if (!shouldDefineSym(ctx, cmd))
    return;

  // Define a symbol.
  ExprValue value = eval(cmd->expression);
  InputSection *sec = value.isAbsolute() ? nullptr : value.sec;
  uint8_t visibility = cmd->hidden ? STV_HIDDEN : STV_DEFAULT;

  // Section addresses are not fixed yet, so only the value of an expression
  // without a section is known now. Setting it early lets scripts use
  // symbols as variables: `alignment = 16; . = ALIGN(., alignment)`.
  uint64_t symValue = value.sec ? 0 : value.getValue();

  Defined newSym(createInternalFile(ctx, cmd->location), STB_GLOBAL, visibility,
                 value.type, symValue, 0, sec);

  Symbol *sym = ctx.symtab->insert(cmd->name);
  sym->mergeVisibility(newSym.stOther);
  newSym.overwrite(*sym);
  sym->isUsedInRegularObj = true;
  cmd->sym = sym;
}

// This function is called from LinkerScript::declareSymbols.
// It creates a placeholder symbol if needed.
void LinkerScript::declareSymbol(SymbolAssignment *cmd) {
  if (!shouldDefineSym(ctx, cmd))
    return;

  uint8_t visibility = cmd->hidden ? STV_HIDDEN : STV_DEFAULT;
  Defined newSym(ctx.internalFile, STB_GLOBAL, visibility, STT_NOTYPE, 0, 0,
                 nullptr);

  // If the symbol is already defined, its order is 0 (with absence indicating
  // 0); otherwise it's assigned the order of the SymbolAssignment.
  Symbol *sym = ctx.symtab->insert(cmd->name);
  if (!sym->isDefined())
    scriptSymOrder.insert({sym, cmd->symOrder});

  // We can't calculate final value right now.
  sym->mergeVisibility(newSym.stOther);
  newSym.overwrite(*sym);

  cmd->sym = sym;
  cmd->provide = false;
  sym->isUsedInRegularObj = true;
  sym->scriptDefined = true;
}

// Symbols defined in script should not be inlined by LTO. At the same time
// we don't know their final values until late stages of link. Here we scan
// over symbol assignment commands and create placeholder symbols if needed.
void LinkerScript::declareSymbols() {
  for (SectionCommand *cmd : sectionCommands) {
    if (auto *assign = dyn_cast<SymbolAssignment>(cmd)) {
      declareSymbol(assign);
      continue;
    }
    auto *osd = dyn_cast<OutputSectionDesc>(cmd);
    // If the output section directive has constraints,
    // we can't say for sure if it is going to be included or not.
    // Skip such sections for now.
    if (!osd || osd->constraint != ConstraintKind::NoConstraint)
      continue;
    for (SectionCommand *sub : osd->commands)
      if (auto *assign = dyn_cast<SymbolAssignment>(sub))
        declareSymbol(assign);
  }
}

void LinkerScript::processSymbolAssignments() {
  // Dot outside an output section still represents a relative address, whose
  // sh_shndx should not be SHN_UNDEF or SHN_ABS. Create a dummy aether section
  // that fills the void outside a section. It has an index of one, which is
  // indistinguishable from any other regular section index.
  aether = make<OutputSection>(ctx, "", 0, SHF_ALLOC);
  aether->sectionIndex = 1;

  // lld's AddressState constructor: the regions start at their origins.
  for (auto &mri : memoryRegions)
    mri.second->curPos = mri.second->getOrigin(*exprCtx);
  AddressState st;
  state = &st;
  st.outSec = aether;

  for (Command &cmd : ctx.sectionCommands) {
    if (cmd.assign)
      addSymbol(cmd.assign);
    else
      for (LayoutCommand &lc : cmd.osec->commands)
        if (lc.ast)
          if (auto *assign = dyn_cast<SymbolAssignment>(lc.ast))
            addSymbol(assign);
  }

  state = nullptr;
}

// This function is called from assignAddresses, while we are
// fixing the output section addresses. This function is supposed
// to set the final value for a given symbol assignment.
void LinkerScript::assignSymbol(SymbolAssignment *cmd, bool inSec) {
  if (cmd->name == ".") {
    setDot(eval(cmd->expression).getValue(), cmd->location, inSec);
    return;
  }

  if (!cmd->sym)
    return;

  ExprValue v = eval(cmd->expression);
  if (v.isAbsolute()) {
    cmd->sym->section = nullptr;
    cmd->sym->value = v.getValue();
  } else {
    cmd->sym->section = v.sec;
    cmd->sym->value = v.getSectionOffset();
  }
  cmd->sym->type = v.type;
}

// Assign addresses to an output section and offsets to its input sections and
// symbol assignments. Return true if the output section's address has changed.
bool LinkerScript::assignOffsets(OutputSection *sec) {
  // lld computes this size when the layout reaches the section: the tagged
  // globals in front of it in `sec` have their new addresses by then.
  InputSection *memtag = ctx.in.memtagGlobalDescriptors;
  if (LLVM_LIKELY(!memtag) || memtag->parent != sec)
    memtag = nullptr;
  const OutputSectionDesc *desc = sec->desc;
  const bool isTbss = (sec->flags & SHF_TLS) && sec->type == SHT_NOBITS;
  const bool sameMemRegion = state->memRegion == sec->memRegion;
  const bool prevLMARegionIsDefault = state->lmaRegion == nullptr;
  const uint64_t savedDot = dot;
  // lld's sec->addrExpr: --section-start, what fixSectionAlignments decided,
  // or the script's address.
  const bool hasAddrExpr = sec->addrExpr ||
                           sec->segmentStart != OutputSection::Inline ||
                           (desc && desc->addrExpr);
  bool addressChanged = false;
  state->memRegion = sec->memRegion;
  state->lmaRegion = sec->lmaRegion;

  if (!(sec->flags & SHF_ALLOC)) {
    // Non-SHF_ALLOC sections have zero addresses.
    dot = 0;
  } else if (isTbss && !hasAddrExpr) {
    // Allow consecutive SHF_TLS SHT_NOBITS output sections. The address range
    // starts from the end address of the previous tbss section.
    if (state->tbssAddr == 0)
      state->tbssAddr = dot;
    else
      dot = state->tbssAddr;
  } else {
    // If there is an explicit address expression this takes precedence over
    // the memory region address.
    if (state->memRegion && !(hasSectionsCommand && hasAddrExpr))
      dot = state->memRegion->curPos;
    if (hasAddrExpr) {
      const uint64_t page = ctx.arg.maxPageSize;
      uint64_t val;
      if (sec->addrExpr) {
        val = *sec->addrExpr;
      } else {
        switch (sec->segmentStart) {
        case OutputSection::Inline:
          val = eval(desc->addrExpr).getValue();
          break;
        case OutputSection::NewPage:
          val = alignToPowerOf2(dot, page);
          break;
        case OutputSection::SamePageOffset:
          val = alignToPowerOf2(dot, page) + dot % page;
          break;
        case OutputSection::TlsPageOffset:
          val = alignToPowerOf2(dot, page) +
                alignToPowerOf2(dot % page, ctx.tlsPhdr->p_align);
          break;
        }
      }
      setDot(val, "", false);
    }

    // If the address of the section has been moved forward by an explicit
    // expression so that it now starts past the current curPos of the enclosing
    // region, we need to expand the current region to account for the space
    // between the previous section, if any, and the start of this section.
    if (state->memRegion && state->memRegion->curPos < dot)
      state->memRegion->curPos = dot;
  }

  state->outSec = sec;
  if (!(hasAddrExpr && hasSectionsCommand)) {
    // ALIGN is respected. sec->alignment is the max of ALIGN and the maximum of
    // input section alignments.
    const uint64_t pos = dot;
    dot = alignToPowerOf2(dot, sec->addralign);
    expandMemoryRegions(dot - pos);
  }
  addressChanged = sec->addr != dot;
  sec->addr = dot;

  // state->lmaOffset is LMA minus VMA. If LMA is explicitly specified via AT()
  // or AT>, recompute state->lmaOffset; otherwise, if both previous/current LMA
  // region is the default, and the two sections are in the same memory region,
  // reuse previous lmaOffset; otherwise, reset lmaOffset to 0. This emulates
  // heuristics described in
  // https://sourceware.org/binutils/docs/ld/Output-Section-LMA.html
  if (desc && desc->lmaExpr) {
    state->lmaOffset = eval(desc->lmaExpr).getValue() - dot;
  } else if (MemoryRegion *mr = sec->lmaRegion) {
    uint64_t lmaStart = alignToPowerOf2(mr->curPos, sec->addralign);
    if (mr->curPos < lmaStart)
      mr->curPos = lmaStart;
    state->lmaOffset = lmaStart - dot;
  } else if (!sameMemRegion || !prevLMARegionIsDefault) {
    state->lmaOffset = 0;
  }

  // Propagate state->lmaOffset to the first "non-header" section.
  if (PhdrEntry *l = sec->ptLoad)
    if (sec == findFirstSection(ctx, l))
      l->lmaOffset = state->lmaOffset;

  // We can call this method multiple times during the creation of
  // thunks and want to start over calculation each time.
  sec->setSize(0);
  if (desc && desc->firstInOverlay)
    state->overlaySize = 0;

  const bool synthesizeAlign =
      ctx.arg.relocatable && ctx.arg.relax && (sec->flags & SHF_EXECINSTR) &&
      ctx.arg.emachine == EM_RISCV;
  // We visited SectionsCommands from processSectionCommands to
  // layout sections. Now, we visit SectionsCommands again to fix
  // section offsets.
  for (LayoutCommand &lc : sec->commands) {
    if (!lc.isInput()) {
      // This handles the assignments to symbol or to the dot.
      if (auto *assign = dyn_cast<SymbolAssignment>(lc.ast)) {
        lc.offset = dot - sec->addr;
        assign->addr = dot;
        assignSymbol(assign, true);
        assign->size = dot - assign->addr;
        continue;
      }

      // Handle BYTE(), SHORT(), LONG(), or QUAD().
      auto *data = cast<ByteCommand>(lc.ast);
      lc.offset = data->offset = dot - sec->addr;
      dot += data->size;
      expandOutputSection(data->size);
      continue;
    }

    // An input section description, or the orphans: the offsets of the
    // sections. Nothing reads the size in between, so it grows once.
    const uint64_t pos = dot;
    if (LLVM_UNLIKELY(!potentialSpillLists.empty() || memtag)) {
      // A potential spill takes no room.
      for (InputSection *isec : lc.sections) {
        if (isec->kind == InputSection::Spill)
          continue;
        if (isec == memtag)
          ctx.in.memtagGlobalDescriptors->updateSize();
        dot = alignToPowerOf2(dot, isec->addralign());
        isec->outSecOff = dot - sec->addr;
        dot += isec->size;
      }
    } else if (LLVM_UNLIKELY(synthesizeAlign)) {
      lc.offset = dot - sec->addr;
      for (InputSection *isec : lc.sections) {
        // If synthesized ALIGN may be needed, call synthesizeAlign and
        // disable the default handling if the return value is true.
        if (!ctx.target->synthesizeAlign(dot, isec))
          dot = alignToPowerOf2(dot, isec->addralign());
        isec->outSecOff = dot - sec->addr;
        dot += isec->size;
      }
    } else if (!inputsChanged && !addressChanged &&
               lc.offset == dot - sec->addr && !lc.sections.empty()) {
      // Same sections at the same place as in the pass before.
      InputSection *last = lc.sections.back();
      dot = sec->addr + last->outSecOff + last->size;
    } else {
      lc.offset = dot - sec->addr;
      dot = assignInputOffsets(*sec, lc.sections, dot);
    }
    expandOutputSection(dot - pos);
  }

  // If .relro_padding is present, round up the end to a common-page-size
  // boundary to protect the last page.
  if (ctx.in.relroPadding && sec == ctx.in.relroPadding->parent)
    expandOutputSection(alignToPowerOf2(dot, ctx.arg.commonPageSize) - dot);

  if (LLVM_UNLIKELY(synthesizeAlign))
    ctx.target->synthesizeAlign(dot, nullptr);

  // Non-SHF_ALLOC sections do not affect the addresses of other OutputSections
  // as they are not part of the process image.
  if (!(sec->flags & SHF_ALLOC)) {
    dot = savedDot;
  } else if (isTbss) {
    // NOBITS TLS sections are similar. Additionally save the end address.
    state->tbssAddr = dot;
    dot = savedDot;
  }
  return addressChanged;
}

void LinkerScript::inheritSpillLists() {
  for (Command &cmd : ctx.sectionCommands) {
    if (!cmd.osec)
      continue;
    for (MergeSyntheticSection *syn : cmd.osec->mergeSections) {
      // The merge synthetic section inherits the potential spill locations of
      // its first contained section.
      auto it = potentialSpillLists.find(syn->sections[0]);
      if (it == potentialSpillLists.end())
        continue;
      PotentialSpillList list = it->second;
      potentialSpillLists.try_emplace(syn, list);
      // Merging may have increased the alignment of a spillable section.
      // Update the alignment of potential spill sections and their containing
      // output sections.
      for (PotentialSpillSection *s = list.head; s; s = s->next) {
        s->p2align = std::max(s->p2align, syn->p2align);
        s->parent->addralign = std::max(s->parent->addralign, s->addralign());
      }
    }
  }
}

bool LinkerScript::hasRegionOverflowed(MemoryRegion *mr) {
  if (!mr)
    return false;
  return mr->curPos - mr->getOrigin(*exprCtx) > mr->getLength(*exprCtx);
}

// Removes the sections for which `pred` holds from a command's list.
template <class Pred> static void eraseSections(LayoutCommand &lc, Pred pred) {
  InputSection **end =
      std::remove_if(lc.sections.begin(), lc.sections.end(), pred);
  lc.sections = lc.sections.slice(0, end - lc.sections.begin());
}

// The command of a potential spill's description.
static LayoutCommand &commandOf(PotentialSpillSection *spill) {
  for (LayoutCommand &lc : spill->parent->commands)
    if (lc.ast == spill->isd)
      return lc;
  __builtin_unreachable();
}

// Spill input sections in reverse order of address assignment to (potentially)
// bring memory regions out of overflow. The size savings of a spill can only be
// estimated, since general linker script arithmetic may occur afterwards.
// Under-estimates may cause unnecessary spills, but over-estimates can always
// be corrected on the next pass.
bool LinkerScript::spillSections() {
  if (potentialSpillLists.empty())
    return false;

  DenseSet<InputSection *> skippedSpills;

  bool spilled = false;
  for (size_t i = ctx.sectionCommands.size(); i-- != 0;) {
    OutputSection *osec = ctx.sectionCommands[i].osec;
    if (!osec || !osec->memRegion)
      continue;

    // Input sections that have replaced a potential spill and should be removed
    // from their input section description.
    DenseSet<InputSection *> spilledInputSections;

    for (size_t j = osec->commands.size(); j-- != 0;) {
      if (!hasRegionOverflowed(osec->memRegion) &&
          !hasRegionOverflowed(osec->lmaRegion))
        break;

      LayoutCommand &lc = osec->commands[j];
      if (!lc.isInput())
        continue;
      for (size_t k = lc.sections.size(); k-- != 0;) {
        InputSection *isec = lc.sections[k];
        // Potential spill locations cannot be spilled.
        if (isec->kind == InputSection::Spill)
          continue;

        auto it = potentialSpillLists.find(isec);
        if (it == potentialSpillLists.end())
          break;

        // Consume spills until finding one that might help, then consume it.
        auto canSpillHelp = [&](PotentialSpillSection *spill) {
          // Spills to the same region that overflowed cannot help.
          if (hasRegionOverflowed(osec->memRegion) &&
              spill->parent->memRegion == osec->memRegion)
            return false;
          if (hasRegionOverflowed(osec->lmaRegion) &&
              spill->parent->lmaRegion == osec->lmaRegion)
            return false;
          return true;
        };
        PotentialSpillList &list = it->second;
        PotentialSpillSection *spill;
        bool erased = false;
        for (spill = list.head; spill; spill = spill->next) {
          if (list.head->next)
            list.head = spill->next;
          else
            erased = true;
          if (canSpillHelp(spill))
            break;
          skippedSpills.insert(spill);
        }
        if (erased)
          potentialSpillLists.erase(isec);
        if (!spill)
          continue;

        // Replace the next spill location with the spilled section and adjust
        // its properties to match the new location. Note that the alignment of
        // the spill section may have diverged from the original due to e.g. a
        // SUBALIGN. Correct assignment requires the spill's alignment to be
        // used, not the original.
        spilledInputSections.insert(isec);
        LayoutCommand &to = commandOf(spill);
        *std::find(to.sections.begin(), to.sections.end(), spill) = isec;
        isec->parent = spill->parent;
        isec->p2align = spill->p2align;

        // Record the (potential) reduction in the region's end position.
        osec->memRegion->curPos -= isec->size;
        if (osec->lmaRegion)
          osec->lmaRegion->curPos -= isec->size;

        // Spilling continues until the end position no longer overflows the
        // region. Then, another round of address assignment will either confirm
        // the spill's success or lead to yet more spilling.
        if (!hasRegionOverflowed(osec->memRegion) &&
            !hasRegionOverflowed(osec->lmaRegion))
          break;
      }

      // Remove any spilled input sections to complete their move.
      if (!spilledInputSections.empty()) {
        spilled = true;
        eraseSections(lc, [&](InputSection *isec) {
          return spilledInputSections.count(isec) != 0;
        });
      }
    }
  }

  // Clean up any skipped spills.
  DenseSet<LayoutCommand *> cmds;
  for (InputSection *s : skippedSpills)
    cmds.insert(&commandOf(asSpill(s)));
  for (LayoutCommand *lc : cmds)
    eraseSections(*lc,
                  [&](InputSection *s) { return skippedSpills.count(s) != 0; });

  return spilled;
}

// Erase any potential spill sections that were not used.
void LinkerScript::erasePotentialSpillSections() {
  if (potentialSpillLists.empty())
    return;

  // Collect the set of input section descriptions that contain potential
  // spills.
  DenseSet<LayoutCommand *> cmds;
  for (const auto &[_, list] : potentialSpillLists)
    for (PotentialSpillSection *s = list.head; s; s = s->next)
      cmds.insert(&commandOf(s));

  for (LayoutCommand *lc : cmds)
    eraseSections(
        *lc, [](InputSection *s) { return s->kind == InputSection::Spill; });

  potentialSpillLists.clear();
}

// Returns indices of ELF headers containing specific section. Each index is a
// zero based number of ELF header listed within PHDRS {} script block.
static SmallVector<size_t, 0> getPhdrIndices(Ctx &ctx, OutputSection *cmd) {
  SmallVector<size_t, 0> ret;
  ArrayRef<PhdrsCommand> vec = ctx.script->phdrsCommands;
  for (StringRef s : cmd->phdrs) {
    size_t i = 0;
    while (i != vec.size() && vec[i].name != s)
      ++i;
    if (i != vec.size())
      ret.push_back(i);
    else if (s != "NONE")
      ErrAlways(ctx) << (cmd->desc ? cmd->desc->location : "<internal>")
                     << ": program header '" << s << "' is not listed in PHDRS";
  }
  return ret;
}

SmallVector<std::unique_ptr<PhdrEntry>, 0> LinkerScript::createPhdrs() {
  SmallVector<std::unique_ptr<PhdrEntry>, 0> ret;

  // Process PHDRS and FILEHDR keywords because they are not
  // real output sections and cannot be added in the following loop.
  for (const PhdrsCommand &cmd : phdrsCommands) {
    auto phdr =
        std::make_unique<PhdrEntry>(ctx, cmd.type, cmd.flags.value_or(PF_R));

    if (cmd.hasFilehdr)
      phdr->add(ctx.out.elfHeader);
    if (cmd.hasPhdrs)
      phdr->add(ctx.out.programHeaders);

    if (cmd.lmaExpr) {
      phdr->p_paddr = eval(cmd.lmaExpr).getValue();
      phdr->hasLMA = true;
    }
    ret.push_back(std::move(phdr));
  }

  // Add output sections to program headers.
  for (OutputSection *sec : ctx.outputSections) {
    // Assign headers specified by linker script
    for (size_t id : getPhdrIndices(ctx, sec)) {
      ret[id]->add(sec);
      if (!phdrsCommands[id].flags) {
        uint32_t flags = PF_R;
        if (sec->flags & SHF_WRITE)
          flags |= PF_W;
        if (sec->flags & SHF_EXECINSTR)
          flags |= PF_X;
        ret[id]->p_flags |= flags;
      }
    }
  }
  return ret;
}

void LinkerScript::printMemoryUsage() {
  std::string os;
  char buf[64];
  auto printSize = [&](uint64_t size) {
    if ((size & 0x3fffffff) == 0)
      snprintf(buf, sizeof(buf), "%10llu GB", (unsigned long long)(size >> 30));
    else if ((size & 0xfffff) == 0)
      snprintf(buf, sizeof(buf), "%10llu MB", (unsigned long long)(size >> 20));
    else if ((size & 0x3ff) == 0)
      snprintf(buf, sizeof(buf), "%10llu KB", (unsigned long long)(size >> 10));
    else
      snprintf(buf, sizeof(buf), " %10llu B", (unsigned long long)size);
    os += buf;
  };
  os += "Memory region         Used Size  Region Size  %age Used\n";
  for (auto &pair : memoryRegions) {
    MemoryRegion *m = pair.second;
    uint64_t usedLength = m->curPos - m->getOrigin(*exprCtx);
    if (m->name.size() < 16)
      os.append(16 - m->name.size(), ' ');
    os += m->name;
    os += ": ";
    printSize(usedLength);
    uint64_t length = m->getLength(*exprCtx);
    if (length != 0) {
      printSize(length);
      double percent = usedLength * 100.0 / length;
      snprintf(buf, sizeof(buf), "    %6.2f%%", percent);
      os += buf;
    }
    os += '\n';
  }
  ctx.e.outs(os);
}

static bool matchesRefTo(ArrayRef<StringRef> names, bool toFirst,
                         StringRef osec) {
  if (toFirst)
    return names[0] == osec;
  return is_contained(names, osec);
}

static void scanCrossRefs(Ctx &ctx, const NoCrossRefCommand &cmd,
                          OutputSection *osec, InputSection *sec) {
  auto &f = *static_cast<ObjFile *>(sec->file);
  for (const Elf_Rela &r : getRelas(*sec)) {
    SymbolRef ref = f.getSymbol(r.getSymbol());
    InputSection *symSec;
    bool isSection;
    if (ref.isLocal()) {
      symSec = ref.isLocalDefined() ? ref.localSection() : nullptr;
      isSection = ref.elfSym().getType() == STT_SECTION;
    } else {
      symSec = ref.global().getSection();
      isSection = ref.global().isSection();
    }
    // A legal cross-reference is when the destination output section is
    // nullptr, osec for a self-reference, or a section that is described by the
    // NOCROSSREFS/NOCROSSREFS_TO command.
    OutputSection *dstOsec = symSec ? symSec->parent : nullptr;
    if (!dstOsec || dstOsec == osec ||
        !matchesRefTo({cmd.outputSections.data, cmd.outputSections.size},
                      cmd.toFirst, dstOsec->name))
      continue;

    std::string toSymName;
    if (!isSection)
      toSymName = toStr(ctx, ref);
    else if (symSec)
      toSymName = symSec->name().str();
    Err(ctx) << sec->getLocation(r.r_offset)
             << ": prohibited cross reference from '" << osec->name << "' to '"
             << toSymName << "' in '" << dstOsec->name << "'";
  }
}

// For each output section described by at least one NOCROSSREFS(_TO) command,
// scan relocations from its input sections for prohibited cross references.
void LinkerScript::checkNoCrossRefs() {
  constexpr size_t chunkSize = 256;
  for (OutputSection *osec : ctx.outputSections) {
    for (const NoCrossRefCommand &noxref : noCrossRefs) {
      ArrayRef<StringRef> names(noxref.outputSections.data,
                                noxref.outputSections.size);
      if (!is_contained(names, osec->name) ||
          (noxref.toFirst && names[0] == osec->name))
        continue;
      for (LayoutCommand &lc : osec->commands) {
        ArrayRef<InputSection *> secs = lc.sections;
        size_t numChunks = (secs.size() + chunkSize - 1) / chunkSize;
        parallelForDiags(ctx, 0, numChunks, [&](size_t c) {
          for (InputSection *sec :
               secs.slice(c * chunkSize,
                          std::min(chunkSize, secs.size() - c * chunkSize))) {
            if (sec->kind == InputSection::Regular && sec->relSecIdx)
              scanCrossRefs(ctx, noxref, osec, sec);
          }
        });
      }
    }
  }
}

namespace {
// The section and value of a script-defined symbol before a pass.
struct SymbolAssignmentValue {
  const Symbol *sym;
  InputSection *section;
  uint64_t value;
};
} // namespace

// Collect section/value pairs of linker-script-defined symbols. This is used to
// check whether symbol values converge.
static SmallVector<SymbolAssignmentValue, 0>
getSymbolAssignmentValues(Ctx &ctx) {
  SmallVector<SymbolAssignmentValue, 0> ret;
  auto add = [&](const SymbolAssignment *assign) {
    if (const Symbol *sym = assign->sym) // sym is nullptr for dot.
      ret.push_back({sym, sym->section, sym->value});
  };
  for (Command &cmd : ctx.sectionCommands) {
    if (cmd.assign) {
      add(cmd.assign);
      continue;
    }
    for (LayoutCommand &lc : cmd.osec->commands)
      if (lc.ast)
        if (auto *assign = dyn_cast<SymbolAssignment>(lc.ast))
          add(assign);
  }
  return ret;
}

// Returns the lexicographical smallest (for determinism) Defined whose
// section/value has changed.
static const Symbol *
getChangedSymbolAssignment(ArrayRef<SymbolAssignmentValue> oldValues) {
  const Symbol *changed = nullptr;
  for (const SymbolAssignmentValue &v : oldValues)
    if ((v.sym->section != v.section || v.sym->value != v.value) &&
        (!changed || v.sym->getName() < changed->getName()))
      changed = v.sym;
  return changed;
}

// Here we assign addresses as instructed by linker script SECTIONS
// sub-commands. Doing that allows us to use final VA values, so here
// we also handle rest commands like symbol assignments and ASSERTs.
std::pair<const OutputSection *, const Symbol *>
LinkerScript::assignAddresses(bool inputsChanged) {
  this->inputsChanged = inputsChanged;
  if (hasSectionsCommand) {
    // With a linker script, assignment of addresses to headers is covered by
    // allocateHeaders().
    dot = ctx.arg.imageBase.value_or(0);
  } else {
    // Assign addresses to headers right now.
    dot = ctx.target->getImageBase();
    ctx.out.elfHeader->addr = dot;
    ctx.out.programHeaders->addr = dot + ctx.out.elfHeader->size();
    dot += getHeaderSize(ctx);
  }

  OutputSection *changedOsec = nullptr;
  // The regions start over while `state` still is what it was (null).
  for (auto &mri : memoryRegions) {
    MemoryRegion *mr = mri.second;
    mr->curPos = mr->getOrigin(*exprCtx);
  }
  AddressState st;
  state = &st;
  errorOnMissingSection = true;
  st.outSec = aether;
  recordedErrors.clear();

  SmallVector<SymbolAssignmentValue, 0> oldValues =
      getSymbolAssignmentValues(ctx);
  for (Command &cmd : ctx.sectionCommands) {
    if (SymbolAssignment *assign = cmd.assign) {
      assign->addr = dot;
      assignSymbol(assign, false);
      assign->size = dot - assign->addr;
      continue;
    }
    if (assignOffsets(cmd.osec) && !changedOsec)
      changedOsec = cmd.osec;
  }

  state = nullptr;
  return {changedOsec, getChangedSymbolAssignment(oldValues)};
}

static void checkMemoryRegion(Ctx &ctx, ExprContext &ec,
                              const MemoryRegion *region,
                              const OutputSection *osec, uint64_t addr) {
  uint64_t osecEnd = addr + osec->size();
  uint64_t regionEnd = region->getOrigin(ec) + region->getLength(ec);
  if (osecEnd > regionEnd) {
    ErrAlways(ctx) << "section '" << osec->name << "' will not fit in region '"
                   << region->name << "': overflowed by "
                   << (osecEnd - regionEnd) << " bytes";
  }
}

void LinkerScript::checkFinalScriptConditions() {
  for (StringRef err : recordedErrors)
    Err(ctx) << err;
  for (const OutputSection *sec : ctx.outputSections) {
    if (const MemoryRegion *memoryRegion = sec->memRegion)
      checkMemoryRegion(ctx, *exprCtx, memoryRegion, sec, sec->addr);
    if (const MemoryRegion *lmaRegion = sec->lmaRegion)
      checkMemoryRegion(ctx, *exprCtx, lmaRegion, sec, sec->getLMA());
  }
}
