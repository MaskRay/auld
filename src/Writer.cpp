//===- Writer.cpp - port of lld/ELF/Writer.cpp ----------------------------===//

#include "Writer.h"
#include "AArch64ErrataFix.h"
#include "ARMErrataFix.h"
#include "BuildId.h"
#include "Compress.h"
#include "DebugNames.h"
#include "Driver.h"
#include "DynRelocs.h"
#include "DynamicSections.h"
#include "InputFiles.h"
#include "LinkerScript.h"
#include "MapFile.h"
#include "Memtag.h"
#include "OutputSections.h"
#include "Relocatable.h"
#include "Relocations.h"
#include "SectionOrder.h"
#include "Support/Parallel.h"
#include "Support/TimeProfiler.h"
#include "Support/Timer.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "Thunks.h"
#include <atomic>
#include <csignal>
#include <fcntl.h>
#include <unistd.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <sys/stat.h>
#endif
#ifdef __linux__
#include <linux/magic.h>
#include <linux/mman.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#endif

using namespace llvm::ELF;

using namespace lld;
using namespace lld::elf;

namespace {
// The output file: a temporary file mapped MAP_SHARED and renamed over the
// target, or anonymous memory that is written out if the target is not a
// regular file (llvm::FileOutputBuffer).
struct OutputBuffer {
  std::string path;
  std::string tempPath;
  uint8_t *buf = nullptr;
  uint64_t size = 0;
  int fd = -1;
  unsigned mode = 0;
  // fd is the file that the output replaces, renamed to tempPath.
  bool reused = false;
  uint64_t tempSeed = 0;

  // Sets tempPath to the next "<path>.tmp<7 hex digits>".
  void nextTempPath() {
    char suffix[8];
    tempSeed = tempSeed * 6364136223846793005 + 1442695040888963407;
    snprintf(suffix, sizeof(suffix), "%07x", unsigned(tempSeed >> 36));
    tempPath = path + ".tmp" + suffix;
  }
};

// The writer writes a linking result to a file.
class Writer {
public:
  Writer(Ctx &ctx) : ctx(ctx), tc(ctx) {}

  void run();

private:
  void sortSections();
  bool resolveShfLinkOrderOnce();
  void finalizeAddressDependentContent();
  void optimizeBasicBlockJumps();
  void sortInputSections();
  void finalizeSections();
  void setReservedSymbolSections();

  SmallVector<std::unique_ptr<PhdrEntry>, 0> createPhdrs();
  void addRelIpltSymbols();
  void addStartEndSymbols();
  void addStartStopSymbols(OutputSection &osec);
  void fixSectionAlignments();
  void compressSections();
  void assignFileOffsets();
  void assignFileOffsetsBinary();
  void setPhdrs();
  void checkExecuteOnly();
  void checkExecuteOnlyReport();
  void checkSections();
  void openFile();
  bool takeOverOldOutput();
  void faultInOutput();
  void zeroReusedOutput();
  void writeTrapInstr();
  template <class E> void writeHeader();
  void writeSections();
  void writeBuildId();
  void commitOutput();
  void discardOutput();

  Ctx &ctx;
  // ThunkCreator holds Thunks that are used at writeTo time.
  ThunkCreator tc;
  OutputBuffer buffer;

  uint64_t fileSize;
  uint64_t sectionHeaderOff;
};
} // namespace

void elf::writeResult(Ctx &ctx) { Writer(ctx).run(); }

static void
removeEmptyPTLoad(Ctx &ctx, SmallVector<std::unique_ptr<PhdrEntry>, 0> &phdrs) {
  auto it = std::stable_partition(phdrs.begin(), phdrs.end(), [&](auto &p) {
    if (p->p_type != PT_LOAD)
      return true;
    if (!p->firstSec)
      return false;
    uint64_t size = p->lastSec->addr + p->lastSec->size() - p->firstSec->addr;
    return size != 0;
  });

  // Clear OutputSection::ptLoad for sections contained in removed
  // segments.
  DenseSet<PhdrEntry *> removed;
  for (auto it2 = it; it2 != phdrs.end(); ++it2)
    removed.insert(it2->get());
  for (OutputSection *sec : ctx.outputSections)
    if (removed.count(sec->ptLoad))
      sec->ptLoad = nullptr;
  phdrs.erase(it, phdrs.end());
}

static Symbol *addOptionalRegular(Ctx &ctx, StringRef name, InputSection *sec,
                                  uint64_t val, uint8_t stOther = STV_HIDDEN) {
  Symbol *s = ctx.symtab->find(name);
  if (!s || s->isDefined() || s->isCommon())
    return nullptr;

  ctx.synthesizedSymbols.push_back(s);
  s->resolve(ctx,
             Defined{ctx.internalFile, STB_GLOBAL, stOther, STT_NOTYPE, val,
                     /*size=*/0, sec});
  s->isUsedInRegularObj = true;
  return s;
}

// The linker is expected to define some symbols depending on
// the linking result. This function defines such symbols.
void elf::addReservedSymbols(Ctx &ctx) {
  if (ctx.arg.emachine == EM_PPC) {
    // glibc *crt1.o has a undefined reference to _SDA_BASE_. Since we don't
    // support Small Data Area, define it arbitrarily as 0.
    addOptionalRegular(ctx, "_SDA_BASE_", nullptr, 0, STV_HIDDEN);
  } else if (ctx.arg.emachine == EM_PPC64) {
    addPPC64SaveRestore(ctx);
  }

  // The Power Architecture 64-bit v2 ABI defines a TableOfContents (TOC) which
  // combines the typical ELF GOT with the small data sections. It commonly
  // includes .got .toc .sdata .sbss. The .TOC. symbol replaces both
  // _GLOBAL_OFFSET_TABLE_ and _SDA_BASE_ from the 32-bit ABI. It is used to
  // represent the TOC base which is offset by 0x8000 bytes from the start of
  // the .got section.
  // We do not allow _GLOBAL_OFFSET_TABLE_ to be defined by input objects as the
  // correctness of some relocations depends on its value.
  StringRef gotSymName =
      (ctx.arg.emachine == EM_PPC64) ? ".TOC." : "_GLOBAL_OFFSET_TABLE_";

  if (Symbol *s = ctx.symtab->find(gotSymName)) {
    if (s->isDefined()) {
      ErrAlways(ctx) << s->file << " cannot redefine linker defined symbol '"
                     << gotSymName << "'";
      return;
    }

    uint64_t gotOff = 0;
    if (ctx.arg.emachine == EM_PPC64)
      gotOff = 0x8000;
    s->resolve(ctx,
               Defined{ctx.internalFile, STB_GLOBAL, STV_HIDDEN, STT_NOTYPE,
                       gotOff, /*size=*/0, ctx.out.elfHeader->anchor(false)});
    ctx.sym.globalOffsetTable = s;
  }

  // The symbols below are relative to an anchor of the ELF header for now;
  // the writer moves them to the anchors of their output sections.
  InputSection *start = ctx.out.elfHeader->anchor(false);
  InputSection *end = ctx.out.elfHeader->anchor(true);

  // __ehdr_start is the location of ELF file headers.
  addOptionalRegular(ctx, "__ehdr_start", start, 0, STV_HIDDEN);

  // __executable_start is not documented, but the expectation of at
  // least the Android libc is that it points to the ELF header.
  addOptionalRegular(ctx, "__executable_start", start, 0, STV_HIDDEN);

  addOptionalRegular(ctx, "__dso_handle", start, 0, STV_HIDDEN);

  // If linker script do layout we do not need to create any standard symbols.
  if (ctx.script->hasSectionsCommand)
    return;

  // lld gives the end symbols the value -1, "the end of the output section";
  // here they sit at offset 0 of its end anchor.
  auto add = [&](StringRef s, InputSection *sec) {
    return addOptionalRegular(ctx, s, sec, 0, STV_DEFAULT);
  };

  ctx.sym.bss = add("__bss_start", start);
  ctx.sym.end1 = add("end", end);
  ctx.sym.end2 = add("_end", end);
  ctx.sym.etext1 = add("etext", end);
  ctx.sym.etext2 = add("_etext", end);
  ctx.sym.edata1 = add("edata", end);
  ctx.sym.edata2 = add("_edata", end);
}

// Demote lazy symbols, and symbols defined in discarded sections so that
// references to them lead to errors.
static void demoteSymbolsAndComputeIsPreemptible(Ctx &ctx) {
  TimeTraceScope timeScope("Demote symbols");
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  constexpr size_t chunkSize = 4096;
  parallelFor(ctx, 0, (syms.size() + chunkSize - 1) / chunkSize, [&](size_t c) {
    size_t begin = c * chunkSize;
    for (Symbol *sym :
         syms.slice(begin, std::min(chunkSize, syms.size() - begin))) {
      if (sym->isDefined()) {
        if (InputSection *sec = sym->section; sec && !sec->isLive()) {
          // Change WEAK to GLOBAL so that if a scanned relocation references
          // sym, maybeReportUndefined will report an error.
          uint8_t binding = sym->isWeak() ? uint8_t(STB_GLOBAL) : sym->binding;
          Undefined(sym->file, binding, sym->stOther, sym->type, sec->shndx)
              .overwrite(*sym);
          // Eliminate from the symbol table, otherwise we would leave an
          // undefined symbol if the symbol is unreferenced in the absence of
          // GC.
          sym->isUsedInRegularObj = false;
        }
      } else if (sym->isLazy() ||
                 (sym->isShared() &&
                  !static_cast<SharedFile *>(sym->file)->isNeeded)) {
        // If all references to a DSO happen to be weak, the DSO is not added
        // to DT_NEEDED: replace its symbols with weak Undefineds.
        uint8_t binding = sym->isLazy() ? sym->binding : uint8_t(STB_WEAK);
        Undefined(ctx.internalFile, binding, sym->stOther, sym->type)
            .overwrite(*sym);
        sym->versionId = VER_NDX_GLOBAL;
      }

      sym->isPreemptible = (sym->isUndefined() || sym->isExported) &&
                           computeIsPreemptible(ctx, *sym);
    }
  });
}

static OutputSection *findSection(Ctx &ctx, StringRef name) {
  for (Command &cmd : ctx.sectionCommands)
    if (cmd.osec && cmd.osec->name == name)
      return cmd.osec;
  return nullptr;
}

static void diagnoseMissingSGSectionAddress(Ctx &ctx) {
  if (!ctx.in.armCmseSGSection->isNeeded())
    return;
  OutputSection *sec = findSection(ctx, ".gnu.sgstubs");
  if (sec && !sec->addrExpr && !(sec->desc && sec->desc->addrExpr) &&
      !ctx.arg.sectionStartMap.count(".gnu.sgstubs"))
    ErrAlways(ctx) << "no address assigned to the veneers output section "
                   << sec->name;
}

// True if os has bytes in the output file.
static bool hasFileBytes(Ctx &ctx, const OutputSection *os) {
  return os->type != SHT_NOBITS && os->size() &&
         (!ctx.arg.oFormatBinary || (os->flags & SHF_ALLOC));
}

// True if all but 16 MiB of the file are output sections: no large holes,
// which a buffer that does not start as zeros would have written.
[[maybe_unused]] static bool isDenseOutput(Ctx &ctx, uint64_t fileSize) {
  uint64_t padding = fileSize;
  for (const OutputSection *os : ctx.outputSections)
    if (hasFileBytes(ctx, os))
      padding -= std::min(padding, os->size());
  return padding <= (16 << 20);
}

// The main function of the writer.
void Writer::run() {
  // Now that we have a complete set of output sections. This function
  // completes section contents. For example, we need to add strings
  // to the string table, and add entries to .got and .plt.
  // finalizeSections does that.
  finalizeSections();
  checkExecuteOnly();
  checkExecuteOnlyReport();

  // Compress sections now, because it changes their size.
  if (LLVM_UNLIKELY(ctx.arg.compressDebugSections ||
                    !ctx.arg.compressSections.empty())) {
    Timer t("compress");
    compressSections();
  }

  {
    Timer t("offsets");
    // Remove empty PT_LOAD to avoid causing the dynamic linker to try to mmap
    // a 0 sized region. This has to be done late since only after
    // assignAddresses we know the size of the sections.
    if (ctx.script->hasSectionsCommand)
      ctx.script->allocateHeaders(ctx.phdrs);
    removeEmptyPTLoad(ctx, ctx.phdrs);

    if (!ctx.arg.oFormatBinary)
      assignFileOffsets();
    else
      assignFileOffsetsBinary();
    setPhdrs();

    // Handle --print-map(-M)/--Map and --cref. Dump them before
    // checkSections() because the files may be useful in case checkSections()
    // or openFile() fails, for example, due to an erroneous file size.
    writeMapAndCref(ctx);

    // Handle --print-memory-usage option.
    if (ctx.arg.printMemoryUsage)
      ctx.script->printMemoryUsage();

    if (ctx.arg.checkSections)
      checkSections();
  }

  // It does not make sense try to open the file if we have error already.
  if (errCount(ctx))
    return;

  TimeTraceScope timeScope("Write output file");
  Timer t("write");
  // Write the result down to a file.
  {
    Timer t("open");
    openFile();
  }
  if (errCount(ctx))
    return;
#ifdef LLD_ELF_POISON_OUTPUT
  if (isDenseOutput(ctx, fileSize)) {
    memset(buffer.buf, 0xaa, fileSize);
    ctx.reusedOutput = true;
  }
#endif

  {
    Timer t("writesec");
    if (LLVM_UNLIKELY(ctx.reusedOutput))
      zeroReusedOutput();
    if (!ctx.arg.oFormatBinary) {
      if (ctx.arg.zSeparate != SeparateSegmentKind::None)
        writeTrapInstr();
      invokeOnKind(ctx.arg.ekind, [&](auto e) { writeHeader<decltype(e)>(); });
    }
    writeSections();
  }

  // Backfill .note.gnu.build-id section content. This is done at last
  // because the content is usually a hash value of the entire output file.
  writeBuildId();
  if (errCount(ctx))
    return discardOutput();
  Timer t2("commit");
  commitOutput();
  if (!ctx.arg.cmseOutputLib.empty())
    writeARMCmseImportLib(ctx);
}

// Returns true if this is a variant of .data.rel.ro.
static bool isRelRoDataSection(Ctx &ctx, StringRef secName) {
  if (!secName.consume_front(".data.rel.ro"))
    return false;
  if (secName.empty())
    return true;
  // If -z keep-data-section-prefix is specified, additionally allow
  // '.data.rel.ro.hot' and '.data.rel.ro.unlikely'.
  if (ctx.arg.zKeepDataSectionPrefix)
    return secName == ".hot" || secName == ".unlikely";
  return false;
}

// Today's loaders have a feature to make segments read-only after
// processing dynamic relocations to enhance security. PT_GNU_RELRO
// is defined for that.
//
// This function returns true if a section needs to be put into a
// PT_GNU_RELRO segment.
static bool isRelroSection(Ctx &ctx, const OutputSection *sec) {
  if (!ctx.arg.zRelro)
    return false;
  if (sec->relro)
    return true;

  uint64_t flags = sec->flags;

  // Non-allocatable or non-writable sections don't need RELRO because
  // they are not writable or not even mapped to memory in the first place.
  // RELRO is for sections that are essentially read-only but need to
  // be writable only at process startup to allow dynamic linker to
  // apply relocations.
  if (!(flags & SHF_ALLOC) || !(flags & SHF_WRITE))
    return false;

  // Once initialized, TLS data segments are used as data templates
  // for a thread-local storage. For each new thread, runtime
  // allocates memory for a TLS and copy templates there. No thread
  // are supposed to use templates directly. Thus, it can be in RELRO.
  if (flags & SHF_TLS)
    return true;

  // .init_array, .preinit_array and .fini_array contain pointers to
  // functions that are executed on process startup or exit. These
  // pointers are set by the static linker, and they are not expected
  // to change at runtime. So they are put into RELRO.
  uint32_t type = sec->type;
  if (type == SHT_INIT_ARRAY || type == SHT_FINI_ARRAY ||
      type == SHT_PREINIT_ARRAY)
    return true;

  // .got contains pointers to external symbols. They are resolved by
  // the dynamic linker when a module is loaded into memory, and after
  // that they are not expected to change. So, it can be in RELRO.
  if (ctx.in.got && sec == ctx.in.got->parent)
    return true;

  // .toc is PowerPC64's GOT-like section; lld keeps it next to .got on
  // every target.
  if (sec->name == ".toc")
    return true;

  // .got.plt contains pointers to external function symbols. They are
  // by default resolved lazily, so we usually cannot put it into RELRO.
  // However, if "-z now" is given, the lazy symbol resolution is
  // disabled, which enables us to put it into RELRO.
  if (sec == ctx.in.gotPlt->parent)
    return ctx.arg.zNow;

  if (ctx.in.relroPadding && sec == ctx.in.relroPadding->parent)
    return true;

  // .dynamic section contains data for the dynamic linker, and
  // there's no need to write to it at runtime, so it's better to put
  // it into RELRO.
  if (sec->name == ".dynamic")
    return true;

  // Sections with some special names are put into RELRO. This is a
  // bit unfortunate because section names shouldn't be significant in
  // ELF in spirit. But in reality many linker features depend on
  // magic section names.
  StringRef s = sec->name;

  bool abiAgnostic = isRelRoDataSection(ctx, s) || s == ".bss.rel.ro" ||
                     s == ".ctors" || s == ".dtors" || s == ".jcr" ||
                     s == ".eh_frame" || s == ".fini_array" ||
                     s == ".init_array" || s == ".preinit_array";

  bool abiSpecific =
      ctx.arg.osabi == ELFOSABI_OPENBSD && s == ".openbsd.randomdata";

  return abiAgnostic || abiSpecific;
}

// We compute a rank for each section. The rank indicates where the
// section should be placed in the file.  Instead of using simple
// numbers (0,1,2...), we use a series of flags. One for each decision
// point when placing the section.
// Using flags has two key properties:
// * It is easy to check if a give branch was taken.
// * It is easy two see how similar two ranks are (see getRankProximity).
enum RankFlags {
  RF_NOT_ADDR_SET = 1 << 27,
  RF_NOT_ALLOC = 1 << 26,
  RF_LARGE_EXEC_WRITE = 1 << 16,
  RF_LARGE_ALT = 1 << 15,
  RF_WRITE = 1 << 14,
  RF_EXEC_WRITE = 1 << 13,
  RF_EXEC = 1 << 12,
  RF_RODATA = 1 << 11,
  RF_LARGE_EXEC = 1 << 10,
  RF_LARGE = 1 << 9,
  RF_NOT_RELRO = 1 << 8,
  RF_NOT_TLS = 1 << 7,
  RF_BSS = 1 << 6,
};

static unsigned getSectionRank(Ctx &ctx, OutputSection &osec) {
  unsigned rank = 0;

  // We want to put section specified by -T option first, so we
  // can start assigning VA starting from them later.
  if (ctx.arg.sectionStartMap.count(osec.name))
    return rank;
  rank |= RF_NOT_ADDR_SET;

  // Allocatable sections go first to reduce the total PT_LOAD size and
  // so debug info doesn't change addresses in actual code.
  if (!(osec.flags & SHF_ALLOC))
    return rank | RF_NOT_ALLOC;

  // Sort sections based on their access permission in the following
  // order: R, RX, RXW, RW(RELRO), RW(non-RELRO).
  //
  // Read-only sections come first such that they go in the PT_LOAD covering the
  // program headers at the start of the file.
  //
  // The layout for writable sections is PT_LOAD(PT_GNU_RELRO(.data.rel.ro
  // .bss.rel.ro) | .data .bss), where | marks where page alignment happens.
  bool isExec = osec.flags & SHF_EXECINSTR;
  bool isWrite = osec.flags & SHF_WRITE;
  bool isLarge = osec.flags & SHF_X86_64_LARGE && ctx.arg.emachine == EM_X86_64;

  if (!isWrite && !isExec) {
    // By default, place large sections after .bss in the order
    // .ltext/.lrodata/.ldata/.lbss, away from small sections and the ELF
    // header. -z nolrodata-after-bss places .ltext/.lrodata before .rodata
    // instead.
    if (isLarge)
      rank |= ctx.arg.zLrodataAfterBss ? RF_LARGE_ALT : 0;
    else
      rank |= ctx.arg.zLrodataAfterBss ? 0 : RF_LARGE;

    if (osec.name == ".interp")
      rank |= 1;
    // Put .note sections at the beginning so that they are likely to be
    // included in a truncate core file. In particular, .note.gnu.build-id, if
    // available, can identify the object file.
    else if (osec.type == SHT_NOTE)
      rank |= 2;
    // Make PROGBITS sections (e.g .rodata .eh_frame) closer to .text to
    // alleviate relocation overflow pressure. Large special sections such as
    // .dynstr and .dynsym can be away from .text.
    else if (osec.type != SHT_PROGBITS)
      rank |= 3;
    else
      rank |= RF_RODATA;
  } else if (isExec) {
    // Place readonly .ltext before .lrodata and writable .ltext after .lbss to
    // keep writable and readonly segments separate.
    if (isLarge) {
      rank |= isWrite ? RF_LARGE_EXEC_WRITE : RF_LARGE_EXEC;
      if (ctx.arg.zLrodataAfterBss)
        rank |= RF_LARGE_ALT;
    } else {
      rank |= isWrite ? RF_EXEC_WRITE : RF_EXEC;
    }
  } else {
    rank |= RF_WRITE;
    // The TLS initialization block needs to be a single contiguous block. Place
    // TLS sections directly before the other RELRO sections.
    if (!(osec.flags & SHF_TLS))
      rank |= RF_NOT_TLS;
    if (isRelroSection(ctx, &osec))
      osec.relro = true;
    else
      rank |= RF_NOT_RELRO;
    // Place .ldata and .lbss after .bss. Making .bss closer to .text
    // alleviates relocation overflow pressure.
    if (isLarge)
      rank |= ctx.arg.zLrodataAfterBss ? RF_LARGE_ALT : RF_LARGE;
  }

  // Within TLS sections, or within other RelRo sections, or within non-RelRo
  // sections, place non-NOBITS sections first.
  if (osec.type == SHT_NOBITS)
    rank |= RF_BSS;

  // Some architectures have additional ordering restrictions for sections
  // within the same PT_LOAD.
  if (ctx.arg.emachine == EM_PPC64) {
    // PPC64 has a number of special SHT_PROGBITS+SHF_ALLOC+SHF_WRITE sections
    // that we would like to make sure appear is a specific order to maximize
    // their coverage by a single signed 16-bit offset from the TOC base
    // pointer.
    StringRef name = osec.name;
    if (name == ".got")
      rank |= 1;
    else if (name == ".toc")
      rank |= 2;
  }

  if (ctx.arg.emachine == EM_RISCV) {
    // .sdata and .sbss are placed closer to make GP relaxation more profitable
    // and match GNU ld.
    StringRef name = osec.name;
    if (name == ".sdata" || (osec.type == SHT_NOBITS && name != ".sbss"))
      rank |= 1;
  }

  return rank;
}

static bool compareSections(Ctx &ctx, const Command &aCmd,
                            const Command &bCmd) {
  const OutputSection *a = aCmd.osec;
  const OutputSection *b = bCmd.osec;

  if (a->sortRank != b->sortRank)
    return a->sortRank < b->sortRank;

  if (!(a->sortRank & RF_NOT_ADDR_SET)) {
    auto ia = ctx.arg.sectionStartMap.find(a->name);
    auto ib = ctx.arg.sectionStartMap.find(b->name);
    return (ia == ctx.arg.sectionStartMap.end() ? 0 : ia->second) <
           (ib == ctx.arg.sectionStartMap.end() ? 0 : ib->second);
  }
  return false;
}

// A statically linked position-dependent executable should only contain
// IRELATIVE relocations and no other dynamic relocations. Encapsulation symbols
// __rel[a]_iplt_{start,end} will be defined for .rel[a].dyn, to be
// processed by the libc runtime. Other executables or DSOs use dynamic tags
// instead.
void Writer::addRelIpltSymbols() {
  if (ctx.arg.isPic)
    return;

  // __rela_iplt_{start,end} are initially defined relative to dummy section 0.
  // We'll override ctx.out.elfHeader with relaDyn later when we are sure that
  // .rela.dyn will be present in the output.
  InputSection *start = ctx.out.elfHeader->anchor(false);
  ctx.sym.relaIpltStart = addOptionalRegular(
      ctx, ctx.arg.isRela ? "__rela_iplt_start" : "__rel_iplt_start", start, 0,
      STV_HIDDEN);
  ctx.sym.relaIpltEnd = addOptionalRegular(
      ctx, ctx.arg.isRela ? "__rela_iplt_end" : "__rel_iplt_end", start, 0,
      STV_HIDDEN);
}

static bool updateRelIpltSymbols(Ctx &ctx) {
  if (ctx.sym.relaIpltStart) {
    // Under Android packing the IRELATIVE relocations are in .rela.plt.
    RelocationSection *dyn =
        ctx.arg.androidPackDynRelocs ? ctx.in.relaPlt : ctx.in.relaDyn;
    if (dyn->isNeeded()) {
      InputSection *oldSec = ctx.sym.relaIpltEnd->section;
      uint64_t oldVal = ctx.sym.relaIpltEnd->value;
      ctx.sym.relaIpltStart->section = dyn;
      ctx.sym.relaIpltEnd->section = dyn;
      ctx.sym.relaIpltEnd->value = dyn->size;
      return (oldSec != ctx.sym.relaIpltEnd->section ||
              oldVal != ctx.sym.relaIpltEnd->value);
    }
  }
  return false;
}

// This function generates assignments for predefined symbols (e.g. _end or
// _etext) and inserts them into the commands sequence to be processed at the
// appropriate time. This ensures that the value is going to be correct by the
// time any references to these symbols are processed and is equivalent to
// defining these symbols explicitly in the linker script.
void Writer::setReservedSymbolSections() {
  if (ctx.sym.globalOffsetTable) {
    // The _GLOBAL_OFFSET_TABLE_ symbol is defined by target convention usually
    // to the start of the .got or .got.plt section.
    InputSection *sec = ctx.in.gotPlt;
    if (!ctx.target->gotBaseSymInGotPlt)
      sec = ctx.in.got;
    ctx.sym.globalOffsetTable->section = sec;
  }

  // .rela_iplt_{start,end} mark the start and the end of the section containing
  // IRELATIVE relocations.
  (void)updateRelIpltSymbols(ctx);

  PhdrEntry *last = nullptr;
  OutputSection *lastRO = nullptr;
  auto isLarge = [&ctx = ctx](OutputSection *osec) {
    return ctx.arg.emachine == EM_X86_64 && osec->flags & SHF_X86_64_LARGE;
  };
  for (auto &p : ctx.phdrs)
    if (p->p_type == PT_LOAD)
      last = p.get();
  for (OutputSection *os : ctx.outputSections)
    if (os->ptLoad && !(os->ptLoad->p_flags & PF_W) && !isLarge(os))
      lastRO = os;

  if (lastRO) {
    // _etext is the first location after the last non-large section in a
    // read-only loadable segment. .text and .ltext may share a segment.
    if (ctx.sym.etext1)
      ctx.sym.etext1->section = lastRO->anchor(true);
    if (ctx.sym.etext2)
      ctx.sym.etext2->section = lastRO->anchor(true);
  }

  if (last) {
    // _edata points to the end of the last non-large mapped initialized
    // section.
    OutputSection *edata = nullptr;
    for (OutputSection *os : ctx.outputSections) {
      if (os->type != SHT_NOBITS && !isLarge(os))
        edata = os;
      if (os == last->lastSec)
        break;
    }

    // An lld symbol relative to a null output section is absolute: -1.
    auto set = [](Symbol *s, OutputSection *os) {
      if (!s)
        return;
      s->section = os ? os->anchor(true) : nullptr;
      s->value = os ? 0 : uint64_t(-1);
    };
    set(ctx.sym.edata1, edata);
    set(ctx.sym.edata2, edata);

    // _end is the first location after the uninitialized data region.
    set(ctx.sym.end1, last->lastSec);
    set(ctx.sym.end2, last->lastSec);
  }

  if (ctx.sym.bss) {
    // On RISC-V, set __bss_start to the start of .sbss if present.
    OutputSection *sbss =
        ctx.arg.emachine == EM_RISCV ? findSection(ctx, ".sbss") : nullptr;
    OutputSection *bss = sbss ? sbss : findSection(ctx, ".bss");
    ctx.sym.bss->section = bss ? bss->anchor(false) : nullptr;
  }
}

// Sort input sections by the special rule for .init_array/.ctors.
static void sortSection(Ctx &ctx, OutputSection &osec) {
  StringRef name = osec.name;

  // Never sort these.
  if (name == ".init" || name == ".fini")
    return;

  if (ctx.script->hasSectionsCommand)
    return;

  if (name == ".init_array" || name == ".fini_array") {
    osec.sortInitFini();
  } else if (name == ".ctors" || name == ".dtors") {
    osec.sortCtorsDtors();
  } else if (ctx.arg.emachine == EM_PPC64 && name == ".toc") {
    // .toc is allocated just after .got and is accessed using GOT-relative
    // relocations. Object files compiled with small code model have an
    // addressable range of [.got, .got + 0xFFFC] for GOT-relative relocations.
    // To reduce the risk of relocation overflow, .toc contents are sorted so
    // that sections having smaller relocation offsets are at beginning of .toc
    assert(osec.commands.size() == 1);
    std::stable_sort(osec.commands[0].sections.begin(),
                     osec.commands[0].sections.end(),
                     [](const InputSection *a, const InputSection *b) {
                       return static_cast<const ObjFile *>(a->file)
                                  ->ppc64SmallCodeModelTocRelocs &&
                              !static_cast<const ObjFile *>(b->file)
                                   ->ppc64SmallCodeModelTocRelocs;
                     });
  }
}

// Sort sections within each InputSectionDescription.
void Writer::sortInputSections() {
  sortSectionsByOrder(ctx);
  for (Command &cmd : ctx.sectionCommands)
    if (cmd.osec)
      sortSection(ctx, *cmd.osec);
}

// lld's LinkerScript::adjustOutputSections: drops the output sections that
// are empty and that nothing refers to.
static void adjustOutputSections(Ctx &ctx) {
  // If the output section contains only symbol assignments, create a
  // corresponding output section. The issue is what to do with linker script
  // like ".foo : { symbol = 42; }". One option would be to convert it to
  // "symbol = 42;". That is, move the symbol out of the empty section
  // description. That seems to be what bfd does for this simple case. The
  // problem is that this is not completely general. bfd, for example, also
  // refuses to drop a section with ". = ALIGN(8)" in it.
  uint64_t flags = SHF_ALLOC;
  LinkerScript &script = *ctx.script;
  ArrayRef<StringRef> defPhdrs;
  bool seenRelro = false;
  for (Command &cmd : ctx.sectionCommands) {
    OutputSection *sec = cmd.osec;
    if (!sec)
      continue;

    // Handle align (e.g. ".foo : ALIGN(16) { ... }").
    if (sec->desc && sec->desc->alignExpr)
      sec->addralign = std::max<uint32_t>(
          sec->addralign, script.eval(sec->desc->alignExpr).getValue());

    bool isEmpty = true;
    for (LayoutCommand &lc : sec->commands)
      isEmpty &= lc.sections.empty();
    bool discardable = isEmpty && script.isDiscardable(*sec);
    // If the output section is non-empty, propagate its flags to the empty
    // ones that follow.
    if (sec->hasInputSections && !discardable)
      flags = sec->flags;

    // We do not want to keep any special flags for output section
    // in case it is empty.
    if (isEmpty) {
      sec->flags =
          flags & ((sec->nonAlloc ? 0 : (uint64_t)SHF_ALLOC) | SHF_WRITE);
      sec->sortRank = getSectionRank(ctx, *sec);
    }

    // The code below may remove empty output sections. We should save the
    // specified program headers (if exist) and propagate them to subsequent
    // sections which do not specify program headers.
    // Note: at this point the order of output sections has not been finalized,
    // because orphans have not been inserted into their expected positions. We
    // will handle them in adjustSectionsAfterSorting().
    if (sec->sectionIndex != UINT32_MAX)
      LinkerScript::maybePropagatePhdrs(*sec, defPhdrs);

    // Discard .relro_padding if we have not seen one RELRO section. Note: when
    // .tbss is the only RELRO section, there is no associated PT_LOAD segment
    // (needsPtLoad), so we don't append .relro_padding in the case.
    if (ctx.in.relroPadding && ctx.in.relroPadding->parent == sec && !seenRelro)
      discardable = true;
    if (discardable) {
      cmd.osec = nullptr;
    } else {
      seenRelro |=
          sec->relro && !(sec->type == SHT_NOBITS && (sec->flags & SHF_TLS));
    }
  }

  elf::erase_if(ctx.sectionCommands,
                [](const Command &cmd) { return !cmd.osec && !cmd.assign; });
}

// We want to find how similar two ranks are.
// The more branches in getSectionRank that match, the more similar they are.
// Since each branch corresponds to a bit flag, we can just use
// countLeadingZeros. A section in an OVERLAY is not an anchor, so that orphan
// sections are not placed inside the OVERLAY.
static int getRankProximity(OutputSection *a, const Command &b) {
  OutputSection *os = b.osec;
  return (os && os->hasInputSections && !(os->desc && os->desc->inOverlay))
             ? countl_zero(uint32_t(a->sortRank ^ os->sortRank))
             : -1;
}

// When placing orphan sections, we want to place them after symbol assignments
// so that an orphan after
//   begin_foo = .;
//   foo : { *(foo) }
//   end_foo = .;
// doesn't break the intended meaning of the begin/end symbols.
// We don't want to go over sections since findOrphanPos is the
// one in charge of deciding the order of the sections.
// We don't want to go over changes to '.', since doing so in
//  rx_sec : { *(rx_sec) }
//  . = ALIGN(0x1000);
//  /* The RW PT_LOAD starts here*/
//  rw_sec : { *(rw_sec) }
// would mean that the RW PT_LOAD would become unaligned.
static bool shouldSkip(const Command &cmd) {
  return cmd.assign && cmd.assign->name != ".";
}

// We want to place orphan sections so that they share as much
// characteristics with their neighbors as possible. For example, if
// both are rw, or both are tls.
static Command *findOrphanPos(Ctx &ctx, Command *b, Command *e) {
  // Place non-alloc orphan sections at the end. This matches how we assign file
  // offsets to non-alloc sections.
  OutputSection *sec = e->osec;
  if (!(sec->flags & SHF_ALLOC))
    return e;

  // As a special case, place .relro_padding before the SymbolAssignment using
  // DATA_SEGMENT_RELRO_END, if present.
  if (ctx.in.relroPadding && sec == ctx.in.relroPadding->parent) {
    Command *i = std::find_if(b, e, [](const Command &a) {
      return a.assign && a.assign->dataSegmentRelroEnd;
    });
    if (i != e)
      return i;
  }

  // Find the most similar output section as the anchor. Rank Proximity is a
  // value in the range [-1, 32] where [0, 32] indicates potential anchors (0:
  // least similar; 32: identical). -1 means not an anchor.
  //
  // In the event of proximity ties, we select the first or last section
  // depending on whether the orphan's rank is smaller.
  int maxP = 0;
  Command *i = e;
  for (Command *j = b; j != e; ++j) {
    int p = getRankProximity(sec, *j);
    if (p > maxP || (p == maxP && j->osec->sortRank <= sec->sortRank)) {
      maxP = p;
      i = j;
    }
  }
  if (i == e)
    return e;

  auto isOutputSecWithInputSections = [](const Command &cmd) {
    return cmd.osec && cmd.osec->hasInputSections;
  };

  // Then, scan backward or forward through the script for a suitable insertion
  // point. If i's rank is larger, the orphan section can be placed before i.
  //
  // However, don't do this if custom program headers are defined. Otherwise,
  // adding the orphan to a previous segment can change its flags, for example,
  // making a read-only segment writable. If memory regions are defined, an
  // orphan section should continue the same region as the found section to
  // better resemble the behavior of GNU ld.
  bool mustAfter =
      ctx.script->hasPhdrsCommands() || !ctx.script->memoryRegions.empty();
  if (i->osec->sortRank <= sec->sortRank || mustAfter) {
    for (Command *j = ++i; j != e; ++j) {
      if (!isOutputSecWithInputSections(*j))
        continue;
      if (getRankProximity(sec, *j) != maxP)
        break;
      i = j + 1;
    }
  } else {
    for (; i != b; --i)
      if (isOutputSecWithInputSections(i[-1]))
        break;
    // Move past the rest of an OVERLAY, including its trailing dot assignment.
    for (; i != b; ++i) {
      OutputSection *os = i[-1].osec;
      if (!os || !(os->desc && os->desc->inOverlay))
        break;
    }
  }

  // As a special case, if the orphan section is the last section, put
  // it at the very end, past any other commands.
  // This matches bfd's behavior and is convenient when the linker script fully
  // specifies the start of the file, but doesn't care about the end (the non
  // alloc sections for example).
  if (std::none_of(i, e, isOutputSecWithInputSections))
    return e;

  while (i != e && shouldSkip(*i))
    ++i;
  return i;
}

// Orphan sections are sections present in the input files which are not
// explicitly placed into the output file by the linker script. The sections
// in the script are in their order already: sort only the orphans, which are
// at the end, and move each to its preferred position, the last one where it
// can share a PT_LOAD.
static void sortOrphanSections(Ctx &ctx) {
  Command *i = ctx.sectionCommands.data();
  Command *e = i + ctx.sectionCommands.size();
  Command *nonScriptI = std::find_if(i, e, [](const Command &cmd) {
    return cmd.osec && cmd.osec->sectionIndex == UINT32_MAX;
  });

  // Sort the orphan sections.
  std::stable_sort(nonScriptI, e, [&](const Command &l, const Command &r) {
    return compareSections(ctx, l, r);
  });

  // As a horrible special case, skip the first . assignment if it is before any
  // section. We do this because it is common to set a load address by starting
  // the script with ". = 0xabcd" and the expectation is that every section is
  // after that.
  Command *firstSectionOrDotAssignment =
      std::find_if(i, e, [](const Command &cmd) { return !shouldSkip(cmd); });
  if (firstSectionOrDotAssignment != e && firstSectionOrDotAssignment->assign)
    ++firstSectionOrDotAssignment;
  i = firstSectionOrDotAssignment;

  while (nonScriptI != e) {
    Command *pos = findOrphanPos(ctx, i, nonScriptI);
    OutputSection *orphan = nonScriptI->osec;

    // As an optimization, find all sections with the same sort rank
    // and insert them with one rotate.
    unsigned rank = orphan->sortRank;
    Command *end = std::find_if(nonScriptI + 1, e, [=](const Command &cmd) {
      return cmd.osec->sortRank != rank;
    });
    std::rotate(pos, nonScriptI, end);
    nonScriptI = end;
  }
}

void Writer::sortSections() {
  TimeTraceScope timeScope("Sort sections");
  // Don't sort if using -r. It is not necessary and we want to preserve the
  // relative order for SHF_LINK_ORDER sections.
  if (ctx.arg.relocatable) {
    adjustOutputSections(ctx);
    return;
  }

  sortInputSections();

  LinkerScript &script = *ctx.script;
  for (Command &cmd : ctx.sectionCommands)
    if (cmd.osec)
      cmd.osec->sortRank = getSectionRank(ctx, *cmd.osec);
  if (!script.hasSectionsCommand) {
    // OutputDescs are mostly contiguous, but may be interleaved with
    // SymbolAssignments in the presence of INSERT commands.
    auto mid = std::stable_partition(
        ctx.sectionCommands.begin(), ctx.sectionCommands.end(),
        [](const Command &cmd) { return cmd.osec; });
    std::stable_sort(ctx.sectionCommands.begin(), mid,
                     [&ctx = ctx](const Command &l, const Command &r) {
                       return compareSections(ctx, l, r);
                     });
  }

  // Process INSERT commands and update output section attributes. From this
  // point onwards the order of ctx.sectionCommands is fixed.
  if (script.active)
    script.processInsertCommands();
  adjustOutputSections(ctx);

  if (script.hasSectionsCommand)
    sortOrphanSections(ctx);

  if (script.active)
    script.adjustSectionsAfterSorting();
}

static bool compareByFilePosition(InputSection *a, InputSection *b) {
  InputSection *la = a->flags & SHF_LINK_ORDER ? a->getLinkOrderDep() : nullptr;
  InputSection *lb = b->flags & SHF_LINK_ORDER ? b->getLinkOrderDep() : nullptr;
  // SHF_LINK_ORDER sections with non-zero sh_link are ordered before
  // non-SHF_LINK_ORDER sections and SHF_LINK_ORDER sections with zero sh_link.
  if (!la || !lb)
    return la && !lb;
  OutputSection *aOut = la->parent;
  OutputSection *bOut = lb->parent;

  if (aOut == bOut)
    return la->outSecOff < lb->outSecOff;
  if (aOut->addr == bOut->addr)
    return aOut->sectionIndex < bOut->sectionIndex;
  return aOut->addr < bOut->addr;
}

// Sorts SHF_LINK_ORDER sections by their linked-to sections. Returns true
// if an input section moved.
bool Writer::resolveShfLinkOrderOnce() {
  TimeTraceScope timeScope("Resolve SHF_LINK_ORDER");
  bool changed = false;
  for (OutputSection *sec : ctx.outputSections) {
    if (!(sec->flags & SHF_LINK_ORDER))
      continue;

    // The ARM.exidx section use SHF_LINK_ORDER, but we have consolidated
    // this processing inside the ARMExidxsyntheticsection::finalizeContents().
    if (!ctx.arg.relocatable && ctx.arg.emachine == EM_ARM &&
        sec->type == SHT_ARM_EXIDX)
      continue;

    // Link order may be distributed across several InputSectionDescriptions.
    // Sorting is performed separately.
    for (LayoutCommand &cmd : sec->commands) {
      if (!cmd.isInput())
        continue;
      bool hasLinkOrder = false;
      for (InputSection *isec : cmd.sections) {
        if (isec->flags & SHF_LINK_ORDER) {
          InputSection *link = isec->getLinkOrderDep();
          if (link && !link->parent) {
            // A section that /DISCARD/ dropped is a dead section to lld,
            // with its name, and with a parent if it stayed placed.
            auto *f = static_cast<ELFFileBase *>(isec->file);
            const uint32_t idx = isec->link();
            std::string name = toStr(ctx, link);
            bool placed = false;
            if (link == ctx.discardedSec && f->isDropped(idx)) {
              name = toStr(ctx, f) + ":(" +
                     f->getSectionName(f->getELFShdrs()[idx]) + ")";
              placed =
                  any_of(ctx.script->deadPlaced, [&](const InputSection *s) {
                    return s->file == f && s->shndx == idx;
                  });
            }
            if (!placed)
              ErrAlways(ctx)
                  << isec << ": sh_link points to discarded section " << name;
          }
          hasLinkOrder = true;
        }
      }
      if (hasLinkOrder && errCount(ctx) == 0) {
        SmallVector<InputSection *, 0> sections(cmd.sections.begin(),
                                                cmd.sections.end());
        std::stable_sort(sections.begin(), sections.end(),
                         compareByFilePosition);
        for (size_t i = 0, n = sections.size(); i != n; ++i) {
          changed |= cmd.sections[i] != sections[i];
          cmd.sections[i] = sections[i];
        }
      }
    }
  }
  return changed;
}

// Assigns addresses, then iterates the address-dependent decisions (GOT
// entries that relaxation gives back, the .eh_frame_hdr encoding) to a fixed
// point.
// The bytes that deleteFallThruJmpInsn dropped from the end of a section.
static const unsigned bytesDropped = 5;

// lld's fixSymbolsAfterShrinking for one symbol of a section that lost its
// last bytes: the value and the size are updated in place.
template <class V, class S>
static void fixSymbolAfterShrinking(const InputSection &sec, V &value,
                                    S &size) {
  const uint64_t newSize = sec.size, oldSize = newSize + bytesDropped;
  if (value > newSize && value <= oldSize)
    value -= bytesDropped;
  else if (value + size > newSize && value <= oldSize &&
           value + size <= oldSize)
    size -= bytesDropped;
}

static void fixSymbolsAfterShrinking(Ctx &ctx) {
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  parallelFor(
      ctx, 0, syms.size(),
      [&](size_t i) {
        Symbol &sym = *syms[i];
        if (sym.isDefined() && sym.section && sym.section->nopFiller)
          fixSymbolAfterShrinking(*sym.section, sym.value, sym.size);
      },
      1024);
  // A local symbol is its entry in the file: the first one to move gives the
  // file a symbol table of its own.
  parallelForEach(ctx, ctx.objectFiles, [&](ObjFile *f) {
    ArrayRef<InputSection *> sections = f->getSections();
    for (uint32_t i = 1, n = f->getFirstGlobal(); i < n; ++i) {
      Elf_Sym es = f->getELFSyms()[i];
      InputSection *sec = sections[f->getSectionIndex(es, i)];
      if (!sec || !sec->nopFiller)
        continue;
      uint64_t value = es.st_value, size = es.st_size;
      fixSymbolAfterShrinking(*sec, value, size);
      if (value == es.st_value && size == es.st_size)
        continue;
      Elf_Sym &copy = f->getWritableELFSyms()[i];
      copy.st_value = value;
      copy.st_size = size;
    }
  });
}

// If basic block sections exist, there are opportunities to delete fall thru
// jumps and shrink jump instructions after basic block reordering.  This
// relaxation pass does that.  It is only enabled when --optimize-bb-jumps
// option is used.
void Writer::optimizeBasicBlockJumps() {
  ctx.script->assignAddresses();
  // For every output section that has executable input sections, this
  // does the following:
  //   1. Deletes all direct jump instructions in input sections that
  //      jump to the following section as it is not required.
  //   2. If there are two consecutive jump instructions, it checks
  //      if they can be flipped and one can be deleted.
  SmallVector<InputSection *, 0> sections;
  bool anyDeleted = false;
  for (OutputSection *osec : ctx.outputSections) {
    if (!(osec->flags & SHF_EXECINSTR))
      continue;
    sections.clear();
    for (LayoutCommand &lc : osec->commands)
      if (lc.isInput())
        sections.insert(sections.end(), lc.sections.begin(), lc.sections.end());
    size_t numDeleted = 0;
    // Delete all fall through jump instructions.  Also, check if two
    // consecutive jump instructions can be flipped so that a fall
    // through jmp instruction can be deleted.
    for (size_t i = 0, e = sections.size(); i != e; ++i) {
      InputSection *next = i + 1 < sections.size() ? sections[i + 1] : nullptr;
      numDeleted += ctx.target->deleteFallThruJmpInsn(*sections[i], next);
    }
    if (numDeleted > 0) {
      ctx.script->assignAddresses();
      anyDeleted = true;
    }
  }

  if (anyDeleted)
    fixSymbolsAfterShrinking(ctx);
}

static bool finalizeSynthetic(SyntheticSection *sec) {
  if (!sec || !sec->isNeeded() || !sec->parent)
    return false;
  TimeTraceScope timeScope("Finalize synthetic sections", sec->name());
  sec->finalizeContents();
  return true;
}

void Writer::finalizeAddressDependentContent() {
  TimeTraceScope timeScope("Finalize address dependent content");
  LinkerScript &script = *ctx.script;
  AArch64Err843419Patcher a64p(ctx);
  ARMErr657417Patcher a32p(ctx);
  // Transforms that move input sections without reading addresses go here.
  if (ctx.arg.randomizeSectionPadding)
    randomizeSectionPadding(ctx);
  if (ctx.arg.branchToBranch)
    ctx.target->relaxCFIJumpTables();
  script.assignAddresses();

  // .ARM.exidx and SHF_LINK_ORDER do not require precise addresses, but they
  // do require the relative addresses of OutputSections because linker scripts
  // can assign Virtual Addresses to OutputSections that are not monotonically
  // increasing. Anything here must be repeatable, since spilling may change
  // section order.
  const auto finalizeOrderDependentContent = [this] {
    bool changed = finalizeSynthetic(ctx.in.armExidx);
    return resolveShfLinkOrderOnce() | changed;
  };
  bool reordered = finalizeOrderDependentContent();
  bool changed = false;

  // Iterate until a fixed point is reached, skipping relocatable links since
  // the final addresses are unavailable.
  uint32_t pass = 0;
  for (uint32_t assignPasses = 0; !ctx.arg.relocatable;) {
    changed |= ctx.target->needsThunks ? tc.createThunks(pass)
                                       : ctx.target->relaxOnce(pass);
    bool spilled = script.spillSections();
    changed |= spilled;
    ++pass;

    // With Thunk Size much smaller than branch range we expect to
    // converge quickly; if we get to 30 something has gone wrong.
    if (changed && pass >= 30) {
      Err(ctx) << "address assignment did not converge";
      break;
    }

    // createFixes gives a section without a section symbol one in .symtab,
    // which then grows even if no patch was added.
    bool symtabGrew = false;
    if (ctx.arg.fixCortexA53Errata843419) {
      if (changed)
        script.assignAddresses();
      uint64_t symtabSize = ctx.in.symTab ? ctx.in.symTab->size : 0;
      changed |= a64p.createFixes();
      symtabGrew = ctx.in.symTab && ctx.in.symTab->size != symtabSize;
    }
    if (ctx.arg.fixCortexA8) {
      if (changed)
        script.assignAddresses();
      changed |= a32p.createFixes();
    }

    // lld finalizes .got and .dynamic as it does the other synthetic
    // sections: the same --time-trace event.
    auto finalize = [](SyntheticSection *sec) {
      const bool traced = LLVM_UNLIKELY(timeTraceProfilerEnabled()) &&
                          sec->isNeeded() && sec->parent;
      if (traced)
        timeTraceProfilerBegin("Finalize synthetic sections", sec->name());
      sec->finalizeContents();
      if (traced)
        timeTraceProfilerEnd();
    };
    uint64_t gotSize = ctx.in.got->size;
    finalize(ctx.in.got);
    changed |= gotSize != ctx.in.got->size;
    // An R_AARCH64_AUTH_RELATIVE place holds 32 bits of the value: only now
    // is it known which entries of .relr.auth.dyn do not fit.
    if (ctx.in.relrAuthDyn)
      changed |= ctx.in.relrAuthDyn->moveLargeAuthRelocs();
    changed |= ctx.in.relaDyn->updateAllocSize();
    if (ctx.in.relrDyn)
      changed |= ctx.in.relrDyn->updateAllocSize();
    if (ctx.in.relrAuthDyn)
      changed |= ctx.in.relrAuthDyn->updateAllocSize();
    if (DynamicSection *dynamic = ctx.in.dynamic; dynamic->parent) {
      uint64_t oldSize = dynamic->size;
      finalize(dynamic);
      changed |= oldSize != dynamic->size;
    }
    changed |= updateRelIpltSymbols(ctx);
    if (ctx.in.memtagGlobalDescriptors)
      changed |= ctx.in.memtagGlobalDescriptors->updateAllocSize();
    if (ctx.in.armCmseSGSection)
      changed |= updateArmCmseSGSize(ctx);
    if (ctx.in.ehFrameHdr && ctx.in.ehFrameHdr->parent &&
        ctx.in.ehFrameHdr->isNeeded())
      changed |= ctx.in.ehFrameHdr->updateAllocSize();

    std::pair<const OutputSection *, const Symbol *> changes =
        script.assignAddresses(changed || reordered || symtabGrew);
    reordered = false;
    if (!changed) {
      // Some symbols may be dependent on section addresses. When we break the
      // loop, the symbol values are finalized because a previous
      // assignAddresses() finalized section addresses.
      if (!changes.first && !changes.second)
        break;
      if (++assignPasses == 5) {
        if (changes.first)
          Err(ctx) << "address (0x" << utohexstr(changes.first->addr, true)
                   << ") of section '" << changes.first->name
                   << "' does not converge";
        if (changes.second)
          Err(ctx) << "assignment to symbol " << changes.second
                   << " does not converge";
        break;
      }
    } else if (spilled) {
      // Spilling can change relative section order.
      reordered = finalizeOrderDependentContent();
    }
    changed = false;
    // Break to avoid duplicate diagnostics from the loop.
    if (errCount(ctx))
      break;
  }

  if (!ctx.arg.relocatable)
    ctx.target->finalizeRelax(pass);

  // Sizes are no longer allowed to grow, so all allowable spills have been
  // taken. Remove any leftover potential spills.
  script.erasePotentialSpillSections();

  // The addresses are final: the relative relocations of the input sections
  // get their places in .rela.dyn.
  if (ctx.hasDynsym || ctx.arg.zIfuncNoplt)
    assignRelativeIndices(ctx);

  if (ctx.arg.relocatable)
    for (OutputSection *sec : ctx.outputSections)
      sec->addr = 0;

  uint64_t imageBase = script.hasSectionsCommand || ctx.arg.relocatable
                           ? 0
                           : ctx.target->getImageBase();
  for (Command &cmd : ctx.sectionCommands) {
    OutputSection *osec = cmd.osec;
    if (!osec)
      continue;
    // Error if the address is below the image base when SECTIONS is absent
    // (e.g. when -Ttext is specified and smaller than the default target image
    // base for no-pie).
    if (osec->addr < imageBase && (osec->flags & SHF_ALLOC)) {
      Err(ctx) << "section '" << osec->name << "' address (0x"
               << utohexstr(osec->addr, true)
               << ") is smaller than image base (0x"
               << utohexstr(imageBase, true) << "); specify --image-base";
    }

    // If addrExpr is set, the address may not be a multiple of the alignment.
    // Warn because this is error-prone.
    if (osec->addr % osec->addralign != 0)
      Warn(ctx) << "address (0x" << utohexstr(osec->addr, true)
                << ") of section " << osec->name
                << " is not a multiple of alignment (" << osec->addralign
                << ")";
  }
}

// In order to allow users to manipulate linker-synthesized sections,
// we had to add synthetic sections to the input section list early,
// even before we make decisions whether they are needed. This allows
// users to write scripts like this: ".mygot : { .got }".
//
// Doing it has an unintended side effects. If it turns out that we
// don't need a .got (for example) at all because there's no
// relocation that needs a .got, we don't want to emit .got.
//
// To deal with the above problem, this function is called after
// scanRelocations is called to remove synthetic sections that turn
// out to be empty.
static bool mayGrowLate(Ctx &ctx, SyntheticSection *sec) {
  // relaxOnce may add GOT entries that need relative relocations.
  if (ctx.arg.isPic && ctx.in.got->hasDeferredEntries &&
      sec == (ctx.in.relrDyn ? static_cast<SyntheticSection *>(ctx.in.relrDyn)
                             : ctx.in.relaDyn))
    return true;
  // Relocations may move here from .relr.auth.dyn, and PPC64PILongBranchThunk
  // adds a relative relocation for its .branch_lt entry.
  return sec == ctx.in.relaDyn &&
         ((ctx.in.relrAuthDyn && ctx.in.relrAuthDyn->isNeeded()) ||
          (ctx.in.ppc64LongBranchTarget && ctx.arg.picThunk));
}

static void removeUnusedSyntheticSections(Ctx &ctx) {
  elf::erase_if(ctx.syntheticSections, [&](SyntheticSection *sec) {
    OutputSection *osec = sec->parent;
    if ((osec && sec->isNeeded()) || mayGrowLate(ctx, sec))
      return false;
    if (!osec)
      return true;
    // Remove the section from its output section: compact the span.
    for (LayoutCommand &cmd : osec->commands) {
      MutableArrayRef<InputSection *> secs = cmd.sections;
      for (size_t i = secs.size(); i-- != 0;) {
        if (secs[i] != sec)
          continue;
        std::copy(secs.begin() + i + 1, secs.end(), secs.begin() + i);
        cmd.sections = secs.slice(0, secs.size() - 1);
        return true;
      }
    }
    return true;
  });
}

// Create output section objects and add them to OutputSections.
void Writer::finalizeSections() {
  {
    Timer t("symbols");
    if (!ctx.arg.relocatable) {
      ctx.out.preinitArray = findSection(ctx, ".preinit_array");
      ctx.out.initArray = findSection(ctx, ".init_array");
      ctx.out.finiArray = findSection(ctx, ".fini_array");

      // The linker needs to define SECNAME_start, SECNAME_end and SECNAME_stop
      // symbols for sections, so that the runtime can get the start and end
      // addresses of each section by section name. Add such symbols.
      addStartEndSymbols();
      for (Command &cmd : ctx.sectionCommands)
        if (cmd.osec)
          addStartStopSymbols(*cmd.osec);

      // Add _DYNAMIC symbol. Unlike GNU gold, our _DYNAMIC symbol has no type.
      // It should be okay as no one seems to care about the type.
      // Even the author of gold doesn't remember why gold behaves that way.
      // https://sourceware.org/ml/binutils/2002-03/msg00360.html
      if (ctx.in.dynamic->parent) {
        Symbol *s = ctx.symtab->insert("_DYNAMIC");
        s->resolve(ctx,
                   Defined{ctx.internalFile, STB_WEAK, STV_HIDDEN, STT_NOTYPE,
                           /*value=*/0, /*size=*/0, ctx.in.dynamic});
        s->isUsedInRegularObj = true;
      }

      // Define __rel[a]_iplt_{start,end} symbols if needed.
      addRelIpltSymbols();

      // RISC-V's gp can address +/- 2 KiB, set it to .sdata + 0x800. This
      // symbol should only be defined in an executable. If .sdata does not
      // exist, its value/section does not matter but it has to be relative, so
      // set its st_shndx arbitrarily to 1 (ctx.out.elfHeader).
      if (ctx.arg.emachine == EM_RISCV && !ctx.arg.shared) {
        OutputSection *sec = findSection(ctx, ".sdata");
        addOptionalRegular(ctx, "__global_pointer$",
                           (sec ? sec : ctx.out.elfHeader)->anchor(false),
                           0x800, STV_DEFAULT);
        // Set riscvGlobalPointer to be used by the optional global pointer
        // relaxation.
        if (ctx.arg.relaxGP) {
          Symbol *s = ctx.symtab->find("__global_pointer$");
          if (s && s->isDefined())
            ctx.sym.riscvGlobalPointer = s;
        }
      }

      if (ctx.arg.emachine == EM_386 || ctx.arg.emachine == EM_X86_64) {
        // On targets that support TLSDESC, _TLS_MODULE_BASE_ is defined in such
        // a way that:
        //
        // 1) Without relaxation: it produces a dynamic TLSDESC relocation that
        // computes 0.
        // 2) With LD->LE relaxation: _TLS_MODULE_BASE_@tpoff = 0 (lowest
        // address in the TLS block).
        //
        // 2) is special cased in @tpoff computation. To satisfy 1), we define
        // it as an absolute symbol of zero. This is different from GNU linkers
        // which define _TLS_MODULE_BASE_ relative to the first TLS section.
        Symbol *s = ctx.symtab->find("_TLS_MODULE_BASE_");
        if (s && s->isUndefined()) {
          s->resolve(ctx, Defined{ctx.internalFile, STB_GLOBAL, STV_HIDDEN,
                                  STT_TLS, /*value=*/0, 0,
                                  /*section=*/nullptr});
          ctx.sym.tlsModuleBase = s;
        }
      }

      // This responsible for splitting up .eh_frame section into
      // pieces. The relocation scan uses those pieces, so this has to be
      // earlier.
      TimeTraceScope timeScope("Finalize .eh_frame");
      if (ctx.in.ehFrame->isNeeded() && ctx.in.ehFrame->parent) {
        TimeTraceScope timeScope("Finalize synthetic sections",
                                 ctx.in.ehFrame->name());
        ctx.in.ehFrame->finalizeContents();
      }
    }

    // If the previous code block defines any non-hidden symbols (e.g.
    // __start_foo), they may be exported.
    if (ctx.arg.exportDynamic)
      for (Symbol *sym : ctx.synthesizedSymbols)
        if (sym->computeBinding(ctx) != STB_LOCAL)
          sym->isExported = true;

    demoteSymbolsAndComputeIsPreemptible(ctx);
    // lld copies the local symbols to .symtab here; SymbolTableSection reads
    // them from the files.
    {
      TimeTraceScope timeScope("Add local symbols");
    }

    if (ctx.arg.copyRelocs && ctx.in.symTab)
      addSectionSymbols(ctx);

    // Change values of linker-script-defined symbols from placeholders
    // (assigned by declareSymbols) to actual definitions.
    if (ctx.script->active)
      ctx.script->processSymbolAssignments();
  }

  if (!ctx.arg.relocatable) {
    TimeTraceScope timeScope("Scan relocations");
    Timer t("scan");
    // Scan relocations. This must be done after every symbol is declared so
    // that we can correctly decide if a dynamic relocation is needed.
    scanRelocations(ctx);
    reportUndefinedSymbols(ctx);
    postScanRelocations(ctx);
    if (ctx.arg.emachine == EM_ARM)
      addARMPltSymbols(ctx);

    if (ctx.arg.unresolvedSymbolsInShlib != UnresolvedPolicy::Ignore) {
      auto diag =
          ctx.arg.unresolvedSymbolsInShlib == UnresolvedPolicy::ReportError &&
                  !ctx.arg.noinhibitExec
              ? DiagLevel::Err
              : DiagLevel::Warn;
      // Error on undefined symbols in a shared object, if all of its DT_NEEDED
      // entries are seen. These cases would otherwise lead to runtime errors
      // reported by the dynamic linker.
      //
      // If a DSO reference is resolved by a SharedSymbol, but the SharedSymbol
      // is overridden by a hidden visibility Defined (which is later discarded
      // due to GC), don't report the diagnostic. However, this may indicate an
      // unintended SharedSymbol.
      for (SharedFile *file : ctx.sharedFiles) {
        bool allNeededIsKnown = true;
        for (StringRef needed : file->dtNeeded)
          allNeededIsKnown &= ctx.symtab->soNames.count(needed) != 0;
        if (!allNeededIsKnown)
          continue;
        for (Symbol *sym : file->requiredSymbols) {
          if (sym->dsoDefined)
            continue;
          if (sym->isUndefined() && !sym->isWeak()) {
            ELFSyncStream(ctx, diag)
                << "undefined reference: " << sym << "\n>>> referenced by "
                << file << " (disallowed by --no-allow-shlib-undefined)";
          } else if (sym->isDefined() &&
                     sym->computeBinding(ctx) == STB_LOCAL) {
            ELFSyncStream(ctx, diag)
                << "non-exported symbol '" << sym << "' in '" << sym->file
                << "' is referenced by DSO '" << file << "'";
          }
        }
      }
    }
  }

  {
    TimeTraceScope timeScope("Add symbols to symtabs");
    Timer t("symtab");
    if (ctx.in.symTab)
      ctx.in.symTab->addSymbols();
    if (ctx.hasDynsym)
      ctx.in.dynSymTab->addSymbols(/*computeBinding=*/!ctx.in.symTab);
  }

  Timer sortTimer("sort");
  removeUnusedSyntheticSections(ctx);
  ctx.script->diagnoseOrphanHandling();
  if (ctx.arg.cmseImplib)
    diagnoseMissingSGSectionAddress(ctx);

  sortSections();

  // Create a list of OutputSections, assign sectionIndex, and populate
  // ctx.in.shStrTab. If -z nosectionheader is specified, drop non-ALLOC
  // sections.
  for (Command &cmd : ctx.sectionCommands)
    if (OutputSection *osec = cmd.osec) {
      if (!ctx.in.shStrTab && !(osec->flags & SHF_ALLOC))
        continue;
      ctx.outputSections.push_back(osec);
      osec->sectionIndex = ctx.outputSections.size();
      if (ctx.in.shStrTab)
        osec->shName = ctx.in.shStrTab->addString(osec->name);
    }

  // Prefer command line supplied address over other constraints.
  for (OutputSection *sec : ctx.outputSections) {
    auto i = ctx.arg.sectionStartMap.find(sec->name);
    if (i != ctx.arg.sectionStartMap.end())
      sec->addrExpr = i->second;
  }

  // This is a bit of a hack. A value of 0 means undef, so we set it
  // to 1 to make __ehdr_start defined. The section number is not
  // particularly relevant.
  ctx.out.elfHeader->sectionIndex = 1;
  ctx.out.elfHeader->setSize(LLD_ELF_SIZEOF(ctx, Ehdr));

  // Binary and relocatable output does not have PHDRS.
  // The headers have to be created before finalize as that can influence the
  // image base.
  if (!ctx.arg.relocatable && !ctx.arg.oFormatBinary) {
    ctx.phdrs = ctx.script->hasPhdrsCommands() ? ctx.script->createPhdrs()
                                               : createPhdrs();
    // lld's addPhdrForSection: a segment for the first section of the type.
    auto addPhdrForSection = [&](uint32_t shType, uint32_t pType) {
      auto i = find_if(ctx.outputSections, [=](OutputSection *cmd) {
        return cmd->type == shType;
      });
      if (i != ctx.outputSections.end())
        ctx.phdrs.emplace_back(std::make_unique<PhdrEntry>(ctx, pType, PF_R))
            ->add(*i);
    };
    // PT_ARM_EXIDX is the ARM EHABI equivalent of PT_GNU_EH_FRAME
    if (ctx.arg.emachine == EM_ARM)
      addPhdrForSection(SHT_ARM_EXIDX, PT_ARM_EXIDX);
    if (ctx.arg.emachine == EM_RISCV)
      addPhdrForSection(SHT_RISCV_ATTRIBUTES, PT_RISCV_ATTRIBUTES);
    ctx.out.programHeaders->setSize(LLD_ELF_SIZEOF(ctx, Phdr) *
                                    ctx.phdrs.size());

    // Find the TLS segment. This happens before the section layout loop.
    for (auto &p : ctx.phdrs)
      if (p->p_type == PT_TLS)
        ctx.tlsPhdr = p.get();
  }

  // Some symbols are defined in term of program headers. Now that we
  // have the headers, we can find out which sections they point to.
  setReservedSymbolSections();

  if (!ctx.script->noCrossRefs.empty()) {
    TimeTraceScope timeScope("Check NOCROSSREFS");
    ctx.script->checkNoCrossRefs();
  }

  sortTimer.stop();

  {
    // Finalize synthetic sections, in lld's order.
    TimeTraceScope timeScope("Finalize synthetic sections");
    Timer t("finalize");
    if (auto *shndx = ctx.in.symTabShndx; shndx && shndx->parent)
      shndx->finalizeContents();
    // --time-trace: the event of a section that lld finalizes here and that
    // has its contents already.
    auto trace = [](SyntheticSection *sec) {
      if (LLVM_UNLIKELY(timeTraceProfilerEnabled()) && sec && sec->isNeeded() &&
          sec->parent)
        TimeTraceScope timeScope("Finalize synthetic sections", sec->name());
    };
    trace(ctx.in.bss);
    trace(ctx.in.bssRelRo);
    trace(ctx.in.shStrTab);
    trace(ctx.in.strTab);
    finalizeSynthetic(ctx.in.got);
    trace(ctx.in.igotPlt);
    trace(ctx.in.gotPlt);
    finalizeSynthetic(ctx.in.relaPlt);
    trace(ctx.in.plt);
    trace(ctx.in.iplt);
    finalizeSynthetic(ctx.in.ppc32Got2);

    // Dynamic section must be the last one in this list and dynamic
    // symbol table section (dynSymTab) must be the first one.
    finalizeSynthetic(ctx.in.relaDyn);
    trace(ctx.in.relrDyn);
    if (ctx.hasDynsym) {
      finalizeSynthetic(ctx.in.dynSymTab);
      finalizeSynthetic(ctx.in.gnuHashTab);
      finalizeSynthetic(ctx.in.hashTab);
      finalizeSynthetic(ctx.in.verDef);
    }
    finalizeSynthetic(ctx.in.ehFrameHdr);
    resolveMergedSymbols(ctx);
    if (ctx.hasDynsym) {
      finalizeSynthetic(ctx.in.verSym);
      finalizeSynthetic(ctx.in.verNeed);
      finalizeSynthetic(ctx.in.dynamic);
    }
  }

  if (!ctx.script->hasSectionsCommand && !ctx.arg.relocatable)
    fixSectionAlignments();

  Timer t("address");
  // This is used to:
  // 1) Create "thunks" (not on x86-64) and give relaxed GOT loads that ended
  //    up out of reach their GOT entries back.
  // 2) Update the sections whose contents depend on addresses.
  finalizeAddressDependentContent();

  // All information needed for OutputSection part of Map file is available.
  if (errCount(ctx))
    return;

  {
    TimeTraceScope timeScope("Finalize synthetic sections");
    // finalizeAddressDependentContent may have added local symbols to the
    // static symbol table.
    if (ctx.in.symTab && ctx.in.symTab->parent) {
      TimeTraceScope timeScope("Finalize synthetic sections",
                               ctx.in.symTab->name());
      ctx.in.symTab->finalizeLateLocals();
      ctx.in.symTab->finalizeContents();
    }
    finalizeSynthetic(ctx.in.debugNames);
    finalizeSynthetic(ctx.in.ppc64LongBranchTarget);
    finalizeSynthetic(ctx.in.armCmseSGSection);
  }

  // Relaxation to delete inter-basic block jumps created by basic block
  // sections. Run after ctx.in.symTab is finalized as optimizeBasicBlockJumps
  // can relax jump instructions based on symbol offset.
  if (ctx.arg.optimizeBBJumps)
    optimizeBasicBlockJumps();

  // Fill other section headers.
  if (ctx.script->active)
    for (OutputSection *sec : ctx.outputSections)
      sec->flattenInputSections();
  for (OutputSection *sec : ctx.outputSections)
    sec->finalize();

  if (ctx.script->active)
    ctx.script->checkFinalScriptConditions();
}

// If a section name is valid as a C identifier (which is rare because of
// the leading '.'), linkers are expected to define __start_<secname> and
// __stop_<secname> symbols. They are at beginning and end of the section,
// respectively. This is not requested by the ELF standard, but GNU ld and
// gold provide the feature, and used by many programs.
void Writer::addStartEndSymbols() {
  // If a section does not exist, there's ambiguity as to how we
  // define _start and _end symbols for an init/fini section. Since
  // the loader assume that the symbols are always defined, we need to
  // always define them. But what value? The loader iterates over all
  // pointers between _start and _end to run global ctors/dtors, so if
  // the section is empty, their symbol values don't actually matter
  // as long as _start and _end point to the same location.
  //
  // That said, we don't want to set the symbols to 0 (which is
  // probably the simplest value) because that could cause some
  // program to fail to link due to relocation overflow, if their
  // program text is above 2 GiB. We use the address of the .text
  // section instead to prevent that failure.
  //
  // In rare situations, the .text section may not exist. If that's the
  // case, use the image base address as a last resort.
  auto define = [=, this](StringRef start, StringRef end, OutputSection *os) {
    if (os) {
      Symbol *startSym = addOptionalRegular(ctx, start, os->anchor(false), 0);
      Symbol *stopSym = addOptionalRegular(ctx, end, os->anchor(true), 0);
      if (startSym || stopSym)
        os->usedInExpression = true;
    } else {
      addOptionalRegular(ctx, start, ctx.out.elfHeader->anchor(false), 0);
      addOptionalRegular(ctx, end, ctx.out.elfHeader->anchor(false), 0);
    }
  };

  define("__preinit_array_start", "__preinit_array_end", ctx.out.preinitArray);
  define("__init_array_start", "__init_array_end", ctx.out.initArray);
  define("__fini_array_start", "__fini_array_end", ctx.out.finiArray);

  // As a special case, don't unnecessarily retain .ARM.exidx, which would
  // create an empty PT_ARM_EXIDX.
  if (OutputSection *sec = findSection(ctx, ".ARM.exidx"))
    define("__exidx_start", "__exidx_end", sec);
}

void Writer::addStartStopSymbols(OutputSection &osec) {
  StringRef s = osec.name;
  if (!isValidCIdentifier(s))
    return;
  StringSaver &ss = ctx.saver;
  Symbol *startSym =
      addOptionalRegular(ctx, ss.save("__start_" + s.str()), osec.anchor(false),
                         0, ctx.arg.zStartStopVisibility);
  Symbol *stopSym =
      addOptionalRegular(ctx, ss.save("__stop_" + s.str()), osec.anchor(true),
                         0, ctx.arg.zStartStopVisibility);
  if (startSym || stopSym)
    osec.usedInExpression = true;
}

static bool needsPtLoad(OutputSection *sec) {
  if (!(sec->flags & SHF_ALLOC))
    return false;

  // Don't allocate VA space for TLS NOBITS sections. The PT_TLS PHDR is
  // responsible for allocating space for them, not the PT_LOAD that
  // contains the TLS initialization image.
  if ((sec->flags & SHF_TLS) && sec->type == SHT_NOBITS)
    return false;
  return true;
}

// Adjust phdr flags according to certain options.
static uint64_t computeFlags(Ctx &ctx, uint64_t flags) {
  if (ctx.arg.omagic)
    return PF_R | PF_W | PF_X;
  if (ctx.arg.executeOnly && (flags & PF_X))
    return flags & ~PF_R;
  return flags;
}

static uint32_t getPhdrFlags(const OutputSection *sec) {
  uint32_t ret = 0;
  // SHF_AARCH64_PURECODE = SHF_ARM_PURECODE
  bool purecode = (sec->ctx.arg.emachine == EM_AARCH64 ||
                   sec->ctx.arg.emachine == EM_ARM) &&
                  (sec->flags & SHF_AARCH64_PURECODE);
  if (!purecode)
    ret |= PF_R;
  if (sec->flags & SHF_WRITE)
    ret |= PF_W;
  if (sec->flags & SHF_EXECINSTR)
    ret |= PF_X;
  return ret;
}

// Ensure data sections are not mixed with executable sections when
// --execute-only is used. --execute-only make pages executable but not
// readable.
void Writer::checkExecuteOnly() {
  if (!ctx.arg.executeOnly)
    return;

  for (OutputSection *osec : ctx.outputSections)
    if (osec->flags & SHF_EXECINSTR)
      for (LayoutCommand &cmd : osec->commands)
        for (InputSection *isec : cmd.sections)
          if (!(isec->flags & SHF_EXECINSTR))
            ErrAlways(ctx) << "cannot place " << isec << " into " << osec->name
                           << ": --execute-only does not support "
                              "intermingling data and code";
}

// Check which input sections of RX output sections don't have the
// SHF_AARCH64_PURECODE or SHF_ARM_PURECODE flag set.
void Writer::checkExecuteOnlyReport() {
  if (ctx.arg.zExecuteOnlyReport == ReportPolicy::None)
    return;

  StringRef purecodeFlagName = ctx.arg.emachine == EM_AARCH64
                                   ? "SHF_AARCH64_PURECODE"
                                   : "SHF_ARM_PURECODE";
  for (OutputSection *osec : ctx.outputSections) {
    if (getPhdrFlags(osec) != (PF_R | PF_X))
      continue;
    for (LayoutCommand &cmd : osec->commands)
      for (InputSection *sec : cmd.sections)
        if (sec->kind != InputSection::Synthetic &&
            !(sec->flags & SHF_AARCH64_PURECODE))
          ELFSyncStream(ctx, toDiagLevel(ctx.arg.zExecuteOnlyReport))
              << "-z execute-only-report: " << sec << " does not have "
              << purecodeFlagName << " flag set";
  }
}

// Decide which program headers to create and which sections to include in each
// one.
SmallVector<std::unique_ptr<PhdrEntry>, 0> Writer::createPhdrs() {
  SmallVector<std::unique_ptr<PhdrEntry>, 0> ret;
  auto addHdr = [&, &ctx = ctx](unsigned type, unsigned flags) -> PhdrEntry * {
    ret.push_back(std::make_unique<PhdrEntry>(ctx, type, flags));
    return ret.back().get();
  };

  // Add the first PT_LOAD segment for regular output sections.
  uint64_t flags = computeFlags(ctx, PF_R);
  PhdrEntry *load = nullptr;

  // nmagic or omagic output does not have PT_PHDR, PT_INTERP, or the readonly
  // PT_LOAD.
  if (!ctx.arg.nmagic && !ctx.arg.omagic) {
    // The first phdr entry is PT_PHDR which describes the program header
    // itself.
    addHdr(PT_PHDR, PF_R)->add(ctx.out.programHeaders);

    // PT_INTERP must be the second entry if exists.
    if (OutputSection *cmd = findSection(ctx, ".interp"))
      addHdr(PT_INTERP, getPhdrFlags(cmd))->add(cmd);

    // Add the headers. We will remove them if they don't fit.
    // In the other partitions the headers are ordinary sections, so they don't
    // need to be added here.
    load = addHdr(PT_LOAD, flags);
    load->add(ctx.out.elfHeader);
    load->add(ctx.out.programHeaders);
  }

  // PT_GNU_RELRO includes all sections that should be marked as
  // read-only by dynamic linker after processing relocations.
  // Current dynamic loaders only support one PT_GNU_RELRO PHDR, give
  // an error message if more than one PT_GNU_RELRO PHDR is required.
  SmallVector<std::unique_ptr<PhdrEntry>, 0> relRos;
  DenseSet<OutputSection *> relroEnds;
  PhdrEntry *activeRelRo = nullptr;
  for (OutputSection *sec : ctx.outputSections) {
    if (!needsPtLoad(sec))
      continue;
    if (isRelroSection(ctx, sec)) {
      if (!activeRelRo) {
        relRos.push_back(std::make_unique<PhdrEntry>(ctx, PT_GNU_RELRO, PF_R));
        activeRelRo = relRos.back().get();
      }
      activeRelRo->add(sec);
    } else if (activeRelRo) {
      activeRelRo = nullptr;
      relroEnds.insert(sec);
    }
  }

  for (OutputSection *sec : ctx.outputSections) {
    if (!needsPtLoad(sec))
      continue;

    // Segments are contiguous memory regions that has the same attributes
    // (e.g. executable or writable). There is one phdr for each segment.
    // Therefore, we need to create a new phdr when the next section has
    // incompatible flags or is loaded at a discontiguous address or memory
    // region using AT or AT> linker script command, respectively.
    uint64_t newFlags = computeFlags(ctx, getPhdrFlags(sec));
    // When --no-rosegment is specified, RO and RX sections are compatible.
    // Similarly, when --no-xosegment is specified, RX and XO sections are
    // compatible.
    uint64_t incompatible = flags ^ newFlags;
    if (!(newFlags & PF_W)) {
      if (ctx.arg.singleRoRx)
        incompatible &= ~PF_X;
      if (ctx.arg.singleXoRx)
        incompatible &= ~PF_R;
    }
    if (incompatible)
      load = nullptr;

    bool sameLMARegion = load && !(sec->desc && sec->desc->lmaExpr) &&
                         sec->lmaRegion == load->firstSec->lmaRegion;
    if (load && !relroEnds.count(sec) &&
        sec->memRegion == load->firstSec->memRegion &&
        (sameLMARegion || load->lastSec == ctx.out.programHeaders) &&
        (ctx.script->hasSectionsCommand || sec->type == SHT_NOBITS ||
         load->lastSec->type != SHT_NOBITS)) {
      load->p_flags |= newFlags;
    } else {
      load = addHdr(PT_LOAD, newFlags);
      flags = newFlags;
    }

    load->add(sec);
  }

  // Add a TLS segment if any.
  auto tlsHdr = std::make_unique<PhdrEntry>(ctx, PT_TLS, PF_R);
  for (OutputSection *sec : ctx.outputSections)
    if (sec->flags & SHF_TLS)
      tlsHdr->add(sec);
  if (tlsHdr->firstSec)
    ret.push_back(std::move(tlsHdr));

  // Add an entry for .dynamic.
  if (OutputSection *sec = ctx.in.dynamic->parent)
    addHdr(PT_DYNAMIC, getPhdrFlags(sec))->add(sec);

  // PT_GNU_RELRO includes all sections that should be marked as
  // read-only by dynamic linker after processing relocations.
  for (std::unique_ptr<PhdrEntry> &phdr : relRos) {
    phdr->p_align = 1;
    ret.push_back(std::move(phdr));
  }

  // PT_GNU_EH_FRAME is a special section pointing on .eh_frame_hdr.
  if (ctx.in.ehFrameHdr && ctx.in.ehFrameHdr->parent &&
      ctx.in.ehFrameHdr->isNeeded())
    addHdr(PT_GNU_EH_FRAME, getPhdrFlags(ctx.in.ehFrameHdr->parent))
        ->add(ctx.in.ehFrameHdr->parent);

  if (ctx.arg.osabi == ELFOSABI_OPENBSD) {
    // PT_OPENBSD_MUTABLE makes the dynamic linker fill the segment with
    // zero data, like bss, but it can be treated differently.
    if (OutputSection *cmd = findSection(ctx, ".openbsd.mutable"))
      addHdr(PT_OPENBSD_MUTABLE, getPhdrFlags(cmd))->add(cmd);

    // PT_OPENBSD_RANDOMIZE makes the dynamic linker fill the segment
    // with random data.
    if (OutputSection *cmd = findSection(ctx, ".openbsd.randomdata"))
      addHdr(PT_OPENBSD_RANDOMIZE, getPhdrFlags(cmd))->add(cmd);

    // PT_OPENBSD_SYSCALLS makes the kernel and dynamic linker register
    // system call sites.
    if (OutputSection *cmd = findSection(ctx, ".openbsd.syscalls"))
      addHdr(PT_OPENBSD_SYSCALLS, getPhdrFlags(cmd))->add(cmd);
  }

  // PT_GNU_STACK is a special section to tell the loader to make the
  // pages for the stack non-executable. If you really want an executable
  // stack, you can pass -z execstack, but that's not recommended for
  // security reasons.
  if (ctx.arg.zGnustack != GnuStackKind::None) {
    unsigned perm = PF_R | PF_W;
    if (ctx.arg.zGnustack == GnuStackKind::Exec)
      perm |= PF_X;
    addHdr(PT_GNU_STACK, perm)->p_memsz = ctx.arg.zStackSize;
  }

  // PT_OPENBSD_NOBTCFI is an OpenBSD-specific feature. That makes
  // the dynamic linker fill the segment with random data.
  if (ctx.arg.zNoBtCfi)
    addHdr(PT_OPENBSD_NOBTCFI, PF_X);

  // PT_OPENBSD_WXNEEDED is a OpenBSD-specific header to mark the executable
  // is expected to perform W^X violations, such as calling mprotect(2) or
  // mmap(2) with PROT_WRITE | PROT_EXEC, which is prohibited by default on
  // OpenBSD.
  if (ctx.arg.zWxneeded)
    addHdr(PT_OPENBSD_WXNEEDED, PF_X);

  if (OutputSection *cmd = findSection(ctx, ".note.gnu.property"))
    addHdr(PT_GNU_PROPERTY, PF_R)->add(cmd);

  // Create one PT_NOTE per a group of contiguous SHT_NOTE sections with the
  // same alignment.
  PhdrEntry *note = nullptr;
  for (OutputSection *sec : ctx.outputSections) {
    if (sec->type == SHT_NOTE && (sec->flags & SHF_ALLOC)) {
      if (!note || (sec->desc && sec->desc->lmaExpr) ||
          note->lastSec->addralign != sec->addralign)
        note = addHdr(PT_NOTE, PF_R);
      note->add(sec);
    } else {
      note = nullptr;
    }
  }
  return ret;
}

// The first section of each PT_LOAD, the first section in PT_GNU_RELRO and the
// first section after PT_GNU_RELRO have to be page aligned so that the dynamic
// linker can set the permissions.
void Writer::fixSectionAlignments() {
  const PhdrEntry *prev = nullptr;
  for (auto &ph : ctx.phdrs) {
    const PhdrEntry *p = ph.get();
    if (p->p_type != PT_LOAD || !p->firstSec)
      continue;
    OutputSection *cmd = p->firstSec;
    if (!cmd->addrExpr && !(cmd->desc && cmd->desc->addrExpr)) {
      // Prefer advancing to align(dot, maxPageSize) + dot%maxPageSize to avoid
      // padding in the file contents.
      //
      // When -z separate-code is used we must not have any overlap in pages
      // between an executable segment and a non-executable segment. We align to
      // the next maximum page size boundary on transitions between executable
      // and non-executable segments.
      //
      // SHT_LLVM_PART_EHDR marks the start of a partition. The partition
      // sections will be extracted to a separate file. Align to the next
      // maximum page size boundary so that we can find the ELF header at the
      // start. We cannot benefit from overlapping p_offset ranges with the
      // previous segment anyway.
      if (ctx.arg.zSeparate == SeparateSegmentKind::Loadable ||
          (ctx.arg.zSeparate == SeparateSegmentKind::Code && prev &&
           (prev->p_flags & PF_X) != (p->p_flags & PF_X)))
        cmd->segmentStart = OutputSection::NewPage;
      // A PT_TLS segment's first section: the page offset is also a multiple
      // of the TLS alignment, so that the TLS block is aligned.
      else if (ctx.tlsPhdr && ctx.tlsPhdr->firstSec == p->firstSec)
        cmd->segmentStart = OutputSection::TlsPageOffset;
      else
        cmd->segmentStart = OutputSection::SamePageOffset;
    }
    prev = p;
  }
}

// Compute an in-file position for a given section. The file offset must be the
// same with its virtual address modulo the page size, so that the loader can
// load executables without any address adjustment.
static uint64_t computeFileOffset(Ctx &ctx, OutputSection *os, uint64_t off,
                                  PhdrEntry *nobitsLoad) {
  // The first section in a PT_LOAD has to have congruent offset and address
  // modulo the maximum page size.
  if (os->ptLoad && os->ptLoad->firstSec == os) {
    uint64_t align = os->ptLoad->p_align;
    return alignTo(off - os->addr % align, align) + os->addr % align;
  }

  // File offsets are not significant for .bss sections other than the first one
  // in a PT_LOAD/PT_TLS. By convention, we keep section offsets monotonically
  // increasing rather than setting to zero.
  if (os->type == SHT_NOBITS && (!ctx.tlsPhdr || ctx.tlsPhdr->firstSec != os))
    return off;

  // If the section is not in a PT_LOAD, we just have to align it.
  if (!os->ptLoad)
    return alignToPowerOf2(off, os->addralign);

  // A size-zero output section does not move the offset, even after a NOBITS.
  if (os->size() == 0 && os->ptLoad == nobitsLoad)
    return off;

  // If two sections share the same PT_LOAD the file offset is calculated
  // using this formula: Off2 = Off1 + (VA2 - VA1).
  OutputSection *first = os->ptLoad->firstSec;
  return first->offset + os->addr - first->addr;
}

static std::string rangeToString(uint64_t addr, uint64_t len) {
  return "[0x" + utohexstr(addr) + ", 0x" + utohexstr(addr + len - 1) + "]";
}

// Assign file offsets to output sections.
void Writer::assignFileOffsets() {
  ctx.out.programHeaders->offset = ctx.out.elfHeader->size();
  uint64_t off = ctx.out.elfHeader->size() + ctx.out.programHeaders->size();

  PhdrEntry *lastRX = nullptr;
  for (auto &p : ctx.phdrs)
    if (p->p_type == PT_LOAD && (p->p_flags & PF_X))
      lastRX = p.get();

  // Layout SHF_ALLOC sections before non-SHF_ALLOC sections. A non-SHF_ALLOC
  // will not occupy file offsets contained by a PT_LOAD.
  PhdrEntry *nobitsLoad = nullptr;
  for (OutputSection *sec : ctx.outputSections) {
    if (!(sec->flags & SHF_ALLOC))
      continue;
    off = computeFileOffset(ctx, sec, off, nobitsLoad);
    sec->offset = off;
    if (sec->type != SHT_NOBITS)
      off += sec->size();
    else if (sec->ptLoad)
      nobitsLoad = sec->ptLoad;

    // If this is a last section of the last executable segment and that
    // segment is the last loadable segment, align the offset of the
    // following section to avoid loading non-segments parts of the file.
    if (ctx.arg.zSeparate != SeparateSegmentKind::None && lastRX &&
        lastRX->lastSec == sec)
      off = alignToPowerOf2(off, ctx.arg.maxPageSize);
  }
  for (OutputSection *osec : ctx.outputSections) {
    if (osec->flags & SHF_ALLOC)
      continue;
    osec->offset = alignToPowerOf2(off, osec->addralign);
    off = osec->offset + osec->size();
  }

  sectionHeaderOff = alignToPowerOf2(off, ctx.arg.wordsize);
  fileSize = sectionHeaderOff +
             (ctx.outputSections.size() + 1) * LLD_ELF_SIZEOF(ctx, Shdr);

  // Our logic assumes that sections have rising VA within the same segment.
  // With use of linker scripts it is possible to violate this rule and get file
  // offset overlaps or overflows. That should never happen with a valid script
  // which does not move the location counter backwards and usually scripts do
  // not do that. Unfortunately, there are apps in the wild, for example, Linux
  // kernel, which control segment distribution explicitly and move the counter
  // backwards, so we have to allow doing that to support linking them. We
  // perform non-critical checks for overlaps in checkSectionOverlap(), but here
  // we want to prevent file size overflows because it would crash the linker.
  for (OutputSection *sec : ctx.outputSections) {
    if (sec->type == SHT_NOBITS)
      continue;
    if ((sec->offset > fileSize) || (sec->offset + sec->size() > fileSize))
      ErrAlways(ctx) << "unable to place section " << sec->name
                     << " at file offset "
                     << rangeToString(sec->offset, sec->size())
                     << "; check your linker script for overflows";
  }
}

void Writer::assignFileOffsetsBinary() {
  // Compute the minimum LMA of all non-empty non-NOBITS sections as minAddr.
  auto needsOffset = [](OutputSection &sec) {
    return sec.type != SHT_NOBITS && (sec.flags & SHF_ALLOC) && sec.size() > 0;
  };
  uint64_t minAddr = UINT64_MAX;
  for (OutputSection *sec : ctx.outputSections)
    if (needsOffset(*sec)) {
      sec->offset = sec->getLMA();
      minAddr = std::min(minAddr, sec->offset);
    }

  // Sections are laid out at LMA minus minAddr.
  fileSize = 0;
  for (OutputSection *sec : ctx.outputSections)
    if (needsOffset(*sec)) {
      sec->offset -= minAddr;
      fileSize = std::max(fileSize, sec->offset + sec->size());
    }
}

// Finalize the program headers. We call this function after we assign
// file offsets and VAs to all sections.
void Writer::setPhdrs() {
  for (std::unique_ptr<PhdrEntry> &p : ctx.phdrs) {
    OutputSection *first = p->firstSec;
    OutputSection *last = p->lastSec;

    // .ARM.exidx sections may not be within a single .ARM.exidx
    // output section. We always want to describe just the
    // SyntheticSection. (lld crashes for a PHDRS segment without sections.)
    if (ctx.in.armExidx && p->p_type == PT_ARM_EXIDX && first) {
      p->p_filesz = ctx.in.armExidx->size;
      p->p_memsz = p->p_filesz;
      p->p_offset = first->offset + ctx.in.armExidx->outSecOff;
      p->p_vaddr = first->addr + ctx.in.armExidx->outSecOff;
      p->p_align = ctx.in.armExidx->addralign();
      if (!p->hasLMA)
        p->p_paddr = first->getLMA() + ctx.in.armExidx->outSecOff;
      return;
    }

    if (first) {
      p->p_filesz = last->offset - first->offset;
      if (last->type != SHT_NOBITS)
        p->p_filesz += last->size();

      p->p_memsz = last->addr + last->size() - first->addr;
      p->p_offset = first->offset;
      p->p_vaddr = first->addr;

      if (!p->hasLMA)
        p->p_paddr = first->getLMA();
    }
  }
}

namespace {
struct SectionOffset {
  OutputSection *sec;
  uint64_t offset;
};
} // namespace

// A helper function for checkSections that checks whether any two sections
// overlap.
static void checkOverlap(Ctx &ctx, StringRef name,
                         std::vector<SectionOffset> &sections,
                         bool isVirtualAddr) {
  elf::sort(sections, [=](const SectionOffset &a, const SectionOffset &b) {
    return a.offset < b.offset;
  });

  // Finding overlap is easy given a vector is sorted by start position.
  // If an element starts before the end of the previous element, they overlap.
  for (size_t i = 1, end = sections.size(); i < end; ++i) {
    SectionOffset a = sections[i - 1];
    SectionOffset b = sections[i];
    if (b.offset >= a.offset + a.sec->size())
      continue;

    // If both sections are in OVERLAY we allow the overlapping of virtual
    // addresses, because it is what OVERLAY was designed for.
    if (isVirtualAddr && a.sec->desc && a.sec->desc->inOverlay && b.sec->desc &&
        b.sec->desc->inOverlay)
      continue;

    Err(ctx) << "section " << a.sec->name << " " << name
             << " range overlaps with " << b.sec->name << "\n>>> "
             << a.sec->name << " range is "
             << rangeToString(a.offset, a.sec->size()) << "\n>>> "
             << b.sec->name << " range is "
             << rangeToString(b.offset, b.sec->size());
  }
}

// Check whether sections overlap for a specific address range (file offsets,
// load and virtual addresses).
void Writer::checkSections() {
  // First, check that section's VAs fit in available address space for target.
  for (OutputSection *os : ctx.outputSections)
    if (os->addr + os->size() < os->addr ||
        (!ctx.arg.is64 && os->addr + os->size() > uint64_t(UINT32_MAX) + 1))
      Err(ctx) << "section " << os->name << " at 0x"
               << utohexstr(os->addr, true) << " of size 0x"
               << utohexstr(os->size(), true)
               << " exceeds available address space";

  // Check for overlapping file offsets. In this case we need to skip any
  // section marked as SHT_NOBITS. These sections don't actually occupy space in
  // the file so Sec->Offset + Sec->Size can overlap with others. --oformat
  // binary writes SHF_ALLOC sections only.
  std::vector<SectionOffset> fileOffs;
  for (OutputSection *sec : ctx.outputSections)
    if (sec->size() > 0 && sec->type != SHT_NOBITS &&
        (!ctx.arg.oFormatBinary || (sec->flags & SHF_ALLOC)))
      fileOffs.push_back({sec, sec->offset});
  checkOverlap(ctx, "file", fileOffs, false);

  // With -r virtual and load addresses are only assigned by the final link.
  if (ctx.arg.relocatable)
    return;

  // Checking for overlapping virtual and load addresses only needs to take
  // into account SHF_ALLOC sections since others will not be loaded.
  // Furthermore, we also need to skip SHF_TLS sections since these will be
  // mapped to other addresses at runtime and can therefore have overlapping
  // ranges in the file.
  std::vector<SectionOffset> vmas;
  for (OutputSection *sec : ctx.outputSections)
    if (sec->size() > 0 && (sec->flags & SHF_ALLOC) && !(sec->flags & SHF_TLS))
      vmas.push_back({sec, sec->addr});
  checkOverlap(ctx, "virtual address", vmas, true);

  // Finally, check that the load addresses don't overlap. This will usually be
  // the same as the virtual addresses but can be different when using a linker
  // script with AT().
  std::vector<SectionOffset> lmas;
  for (OutputSection *sec : ctx.outputSections)
    if (sec->size() > 0 && (sec->type != SHT_NOBITS) &&
        (sec->flags & SHF_ALLOC) && !(sec->flags & SHF_TLS))
      lmas.push_back({sec, sec->getLMA()});
  checkOverlap(ctx, "load address", lmas, false);
}

// The entry point address is chosen in the following ways.
//
// 1. the '-e' entry command-line option;
// 2. the ENTRY(symbol) command in a linker control script;
// 3. the value of the symbol _start, if present;
// 4. the number represented by the entry symbol, if it is a number;
// 5. the address 0.
static uint64_t getEntryAddr(Ctx &ctx) {
  // Case 1, 2 or 3
  if (Symbol *b = ctx.symtab->find(ctx.arg.entry))
    return b->getVA(ctx);

  // Case 4
  uint64_t addr;
  if (to_integer(ctx.arg.entry, addr))
    return addr;

  // Case 5
  if (ctx.arg.warnMissingEntry)
    Warn(ctx) << "cannot find entry symbol " << ctx.arg.entry
              << "; not setting start address";
  return 0;
}

template <class E> void Writer::writeHeader() {
  uint8_t *buf = ctx.bufferStart;
  memcpy(buf, "\177ELF", 4);
  auto *eHdr = reinterpret_cast<typename E::Ehdr *>(buf);
  eHdr->e_ident[EI_CLASS] = E::is64 ? ELFCLASS64 : ELFCLASS32;
  eHdr->e_ident[EI_DATA] = E::isBE ? ELFDATA2MSB : ELFDATA2LSB;
  eHdr->e_ident[EI_VERSION] = EV_CURRENT;
  eHdr->e_ident[EI_OSABI] = ctx.arg.osabi;
  eHdr->e_ident[EI_ABIVERSION] = 0;
  eHdr->e_machine = ctx.arg.emachine;
  eHdr->e_version = EV_CURRENT;
  eHdr->e_flags = ctx.arg.eflags;
  eHdr->e_ehsize = sizeof(typename E::Ehdr);
  eHdr->e_phnum = ctx.phdrs.size();
  eHdr->e_shentsize = sizeof(typename E::Shdr);
  if (!ctx.arg.relocatable) {
    eHdr->e_phoff = sizeof(typename E::Ehdr);
    eHdr->e_phentsize = sizeof(typename E::Phdr);
  }
  eHdr->e_type = ctx.arg.isPic         ? ET_DYN
                 : ctx.arg.relocatable ? ET_REL
                                       : ET_EXEC;
  eHdr->e_entry = getEntryAddr(ctx);

  // Write the program header table.
  auto *hBuf = reinterpret_cast<typename E::Phdr *>(eHdr + 1);
  for (std::unique_ptr<PhdrEntry> &p : ctx.phdrs) {
    hBuf->p_type = p->p_type;
    hBuf->p_flags = p->p_flags;
    hBuf->p_offset = p->p_offset;
    hBuf->p_vaddr = p->p_vaddr;
    hBuf->p_paddr = p->p_paddr;
    hBuf->p_filesz = p->p_filesz;
    hBuf->p_memsz = p->p_memsz;
    hBuf->p_align = p->p_align;
    ++hBuf;
  }

  // If -z nosectionheader is specified, omit the section header table.
  if (!ctx.in.shStrTab)
    return;
  eHdr->e_shoff = sectionHeaderOff;

  // Write the section header table.
  //
  // The ELF header can only store numbers up to SHN_LORESERVE in the e_shnum
  // and e_shstrndx fields. When the value of one of these fields exceeds
  // SHN_LORESERVE ELF requires us to put sentinel values in the ELF header and
  // use fields in the section header at index 0 to store
  // the value. The sentinel values and fields are:
  // e_shnum = 0, SHdrs[0].sh_size = number of sections.
  // e_shstrndx = SHN_XINDEX, SHdrs[0].sh_link = .shstrtab section index.
  auto *sHdrs = reinterpret_cast<typename E::Shdr *>(buf + sectionHeaderOff);
  size_t num = ctx.outputSections.size() + 1;
  if (num >= SHN_LORESERVE)
    sHdrs->sh_size = num;
  else
    eHdr->e_shnum = num;

  uint32_t strTabIndex = ctx.in.shStrTab->parent->sectionIndex;
  if (strTabIndex >= SHN_LORESERVE) {
    sHdrs->sh_link = strTabIndex;
    eHdr->e_shstrndx = SHN_XINDEX;
  } else {
    eHdr->e_shstrndx = strTabIndex;
  }

  for (OutputSection *sec : ctx.outputSections)
    sec->template writeHeaderTo<E>(++sHdrs);
}

#ifndef _WIN32
// As llvm::sys::RemoveFileOnSignal: a signal that ends the link removes the
// temporary file first, then takes its default action (SA_RESETHAND).
static void removeTempOutput(int sig) {
  if (const char *path = tempOutput.exchange(nullptr))
    unlink(path);
  raise(sig);
}
#endif

#ifdef SYS_cachestat
// The process's file mode creation mask, without changing it under the feet
// of other threads.
static bool getUmask(mode_t &mask) {
  char buf[256];
  int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return false;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  buf[std::max<ssize_t>(n, 0)] = 0;
  const char *p = strstr(buf, "\nUmask:");
  if (!p)
    return false;
  mask = strtoul(p + 7, nullptr, 8);
  return true;
}
#endif

// Makes the old output file the new one (buffer.fd, renamed to tempPath) if
// nobody can tell and it saves page allocation. True if it has left its name.
bool Writer::takeOverOldOutput() {
#ifdef SYS_cachestat
  constexpr uint64_t minSize = 1 << 20;
  if (fileSize < minSize || !isDenseOutput(ctx, fileSize))
    return false;
  int fd = open(buffer.path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  struct stat st;
  struct cachestat_range range = {0, 0};
  struct cachestat cs;
  mode_t mask;
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
            st.st_uid == geteuid() && st.st_gid == getegid() &&
            st.st_size != 0 &&
            uint64_t(st.st_size) <= fileSize + fileSize / 4 &&
            flistxattr(fd, nullptr, 0) == 0 && getUmask(mask) &&
            syscall(SYS_cachestat, fd, &range, &cs, 0) == 0 &&
            cs.nr_cache * sysconf(_SC_PAGESIZE) >= uint64_t(st.st_size) &&
            cs.nr_writeback == 0;
  for (int tries = 0; ok; ++tries) {
    buffer.nextTempPath();
    if (renameat2(AT_FDCWD, buffer.path.c_str(), AT_FDCWD,
                  buffer.tempPath.c_str(), RENAME_NOREPLACE) == 0)
      break;
    ok = errno == EEXIST && tries != 128;
  }
  if (!ok) {
    close(fd);
    return false;
  }
  // Nobody opens the renamed file anymore. If somebody has it open or
  // mapped (no write lease), it keeps its contents: the output is a new file.
  mode_t mode = buffer.mode & ~mask;
  if (fcntl(fd, F_SETLEASE, F_WRLCK) != 0 ||
      fcntl(fd, F_SETLEASE, F_UNLCK) != 0 ||
      ((st.st_mode & 07777) != mode && fchmod(fd, mode) != 0)) {
    unlink(buffer.tempPath.c_str());
    replacedOutputFd = fd;
    return true;
  }
  buffer.fd = fd;
  buffer.reused = ctx.reusedOutput = true;
  return true;
#else
  return false;
#endif
}

// Open a result file.
void Writer::openFile() {
  if (fileSize != size_t(fileSize) ||
      (ctx.arg.is64 ? uint64_t(INT64_MAX) : UINT32_MAX) < fileSize) {
    std::string msg = "output file too large: " + std::to_string(fileSize) +
                      " bytes\nsection sizes:\n";
    for (OutputSection *os : ctx.outputSections)
      msg += os->name.str() + ' ' + std::to_string(os->size()) + "\n";
    ErrAlways(ctx) << msg;
    return;
  }

  buffer.path = ctx.arg.outputFile.str();
  buffer.size = fileSize;
  buffer.mode = ctx.arg.relocatable ? 0666 : 0777;
  auto fail = [&](int err) {
    ErrAlways(ctx) << "failed to open " << ctx.arg.outputFile << ": "
                   << errnoMessage(err);
  };

  // A regular file, or one that does not exist, is replaced through a mapped
  // temporary file. Anything else (a device, a pipe, "-") is written from
  // memory when the output is committed.
  bool onDisk = buffer.path != "-" && fileSize != 0 && ctx.arg.mmapOutputFile;
  buffer.tempSeed = uint64_t(getpid()) * 0x9e3779b97f4a7c15 ^
                    reinterpret_cast<uintptr_t>(&buffer) ^
                    uint64_t(time(nullptr));
  fs::file_status st;
  if (buffer.path != "-" && fs::status(buffer.path.c_str(), st) == 0) {
    if (st.type == fs::file_type::directory)
      return fail(EISDIR);
    if (st.type == fs::file_type::regular) {
      // lld removes the old file now, so a failed link leaves none. If the
      // file is not taken over it stays open: its pages are freed by the exit
      // helper, not here.
      if (!(onDisk && takeOverOldOutput())) {
#ifdef _WIN32
        // lld renames the file to "<path><8 hex digits>.tmp" first: a file
        // that is open can be renamed and deleted, but its name stays taken.
        char suffix[16];
        snprintf(suffix, sizeof(suffix), "%08x.tmp", unsigned(buffer.tempSeed));
        std::string old = buffer.path + suffix;
        fs::remove(fs::rename(buffer.path.c_str(), old.c_str())
                       ? buffer.path.c_str()
                       : old.c_str());
#else
        replacedOutputFd = elf::openFile(buffer.path.c_str(), O_RDONLY);
        if (replacedOutputFd >= 0 || errno != ENOENT)
          unlink(buffer.path.c_str());
#endif
      }
    } else {
      onDisk = false;
    }
  }

  if (onDisk) {
    // open(O_CREAT | O_EXCL) of "<path>.tmp<7 hex digits>".
    for (int tries = 0; buffer.fd < 0; ++tries) {
      buffer.nextTempPath();
      buffer.fd = elf::openFile(buffer.tempPath.c_str(),
                                O_RDWR | O_CREAT | O_EXCL, buffer.mode);
      if (buffer.fd < 0 && (errno != EEXIST || tries == 128))
        return fail(errno);
    }
    tempOutput = buffer.tempPath.c_str();
#ifdef _WIN32
    // As LLVM's TempFile: the file goes with its last handle, at the latest at
    // the exit, unless commitOutput keeps it.
    setDeleteOnClose(buffer.fd, true);
#else
    // LLVM's IntSigs and KillSigs.
    struct sigaction sa = {};
    sa.sa_handler = removeTempOutput;
#ifdef LLD_ELF_TSAN
    // TSan would run the handler for the abort of a report inside its
    // runtime, which can deadlock.
    sa.sa_handler = SIG_DFL;
#endif
    sa.sa_flags = SA_NODEFER | SA_RESETHAND;
    for (int sig : {SIGHUP, SIGINT, SIGTERM, SIGUSR2, SIGILL, SIGTRAP, SIGABRT,
                    SIGFPE, SIGBUS, SIGSEGV, SIGQUIT, SIGSYS, SIGXCPU, SIGXFSZ})
      sigaction(sig, &sa, nullptr);
#endif
    int err = 0;
    if (int e = resizeFile(buffer.fd, fileSize))
      err = e;
#ifdef __linux__
    // Reserve the blocks now: a full disk is an error here, not a SIGBUS
    // while writing. tmpfs would zero every page here, serially, so it is
    // only asked whether the file fits.
    else if (struct statfs fs; fstatfs(buffer.fd, &fs) == 0 &&
                               fs.f_type == TMPFS_MAGIC &&
                               uint64_t(fs.f_bavail) * fs.f_bsize >= fileSize)
      ;
    else if (int e = posix_fallocate(buffer.fd, 0, fileSize);
             e && e != EINVAL && e != EOPNOTSUPP)
      err = e;
#endif
    if (err) {
      discardOutput();
      return fail(err);
    }
    if (void *p = mapFileForWrite(buffer.fd, fileSize)) {
      buffer.buf = static_cast<uint8_t *>(p);
      asanPoison(buffer.buf + fileSize, -fileSize & 4095);
      ctx.bufferStart = buffer.buf;
#ifdef __linux__
      // Huge pages for the file mapping only: fewer faults while writing.
      madvise(p, fileSize, MADV_HUGEPAGE);
      Timer t("fault");
      faultInOutput();
#endif
      return;
    }
    // As lld: fall back to memory if the file cannot be mapped.
    discardOutput();
  }

  buffer.buf =
      static_cast<uint8_t *>(mmapAnon(std::max<uint64_t>(fileSize, 1)));
  if (!buffer.buf)
    return fail(ENOMEM);
  ctx.bufferStart = buffer.buf;
}

#ifdef __linux__
// Touches one byte per 2 MiB of the output mapping (one thread per huge
// page), or maps the existing pages of a file that was taken over.
void Writer::faultInOutput() {
  constexpr uint64_t hugePage = uint64_t(2) << 20;
  uint8_t *buf = buffer.buf;
  const uint64_t size = fileSize;
  if (buffer.reused)
    parallelFor(ctx, 0, (size + hugePage - 1) / hugePage, [=](size_t i) {
      madvise(buf + i * hugePage, std::min(hugePage, size - i * hugePage),
              MADV_POPULATE_WRITE);
    });
  else
    parallelFor(ctx, 0, (size + hugePage - 1) / hugePage,
                [=](size_t i) { buf[i * hugePage] = 0; });
}
#endif

void Writer::discardOutput() {
  if (buffer.fd >= 0) {
    close(buffer.fd);
    fs::remove(buffer.tempPath.c_str());
    tempOutput = nullptr;
    buffer.fd = -1;
  }
}

void Writer::commitOutput() {
  TimeTraceScope timeScope("Commit buffer to disk");
  auto fail = [&](int err) {
    Err(ctx) << "failed to write output '" << buffer.path
             << "': " << errnoMessage(err);
  };
  if (buffer.path == "-") {
    ctx.e.outs(StringRef(reinterpret_cast<char *>(buffer.buf), fileSize));
    return;
  }
  if (ctx.e.disableOutput)
    return discardOutput();
  if (buffer.fd >= 0) {
    // The mapping holds the file open for writing, so executing the output
    // fails with ETXTBSY until it is gone. Zapping in parallel is 5x faster.
    uint8_t *buf = buffer.buf;
    const uint64_t size = fileSize;
    asanUnpoison(buf + size, -size & 4095);
#ifdef __linux__
    constexpr uint64_t chunk = uint64_t(4) << 20;
    parallelFor(ctx, 0, (size + chunk - 1) / chunk, [=](size_t i) {
      madvise(buf + i * chunk, std::min(chunk, size - i * chunk),
              MADV_DONTNEED);
    });
#endif
    unmapFile(buffer.buf, fileSize);
#ifdef _WIN32
    setDeleteOnClose(buffer.fd, false);
#endif
    // Atomically replace the existing file with the new one.
#ifdef SYS_cachestat
    if (buffer.reused)
      futimens(buffer.fd, nullptr);
#endif
    close(buffer.fd);
    buffer.fd = -1;
    if (int err = fs::rename(buffer.tempPath.c_str(), buffer.path.c_str())) {
      fs::remove(buffer.tempPath.c_str());
      fail(err);
    }
    tempOutput = nullptr;
    return;
  }
  int fd = elf::openFile(buffer.path.c_str(), O_WRONLY | O_CREAT | O_TRUNC,
                         buffer.mode);
  if (fd < 0)
    return fail(errno);
  for (uint64_t off = 0; off != fileSize;) {
    ssize_t n = write(fd, buffer.buf + off,
                      std::min<uint64_t>(fileSize - off, 1 << 30));
    if (n < 0) {
      if (errno == EINTR)
        continue;
      // lld writes through a raw_fd_ostream, whose destructor ends the
      // process with this line on an error.
      std::string msg =
          "LLVM ERROR: IO failure on output stream: " + errnoMessage(errno) +
          "\n";
      close(fd);
      ctx.e.flushStreams();
      (void)!write(2, msg.data(), msg.size());
      exitLld(1);
    }
    off += n;
  }
  close(fd);
}

static void fillTrap(std::array<uint8_t, 4> trapInstr, uint8_t *i,
                     uint8_t *end) {
  for (; i + 4 <= end; i += 4)
    memcpy(i, trapInstr.data(), 4);
}

// Fill the last page of executable segments with trap instructions
// instead of leaving them as zero. Even though it is not required by any
// standard, it is in general a good thing to do for security reasons.
//
// We'll leave other pages in segments as-is because the rest will be
// overwritten by output sections.
void Writer::writeTrapInstr() {
  // Fill the gaps between sections of an executable segment.
  OutputSection *prev = nullptr;
  for (OutputSection *sec : ctx.outputSections) {
    PhdrEntry *p = sec->ptLoad;
    if (!p || !(p->p_flags & PF_X))
      continue;
    if (prev && prev->ptLoad == p)
      fillTrap(ctx.target->trapInstr,
               ctx.bufferStart + alignDown(prev->offset + prev->size(), 4),
               ctx.bufferStart + sec->offset);
    prev = sec;
  }

  for (std::unique_ptr<PhdrEntry> &p : ctx.phdrs)
    if (p->p_type == PT_LOAD && (p->p_flags & PF_X))
      fillTrap(
          ctx.target->trapInstr,
          ctx.bufferStart + alignDown(p->firstSec->offset + p->p_filesz, 4),
          ctx.bufferStart + alignToPowerOf2(p->firstSec->offset + p->p_filesz,
                                            ctx.arg.maxPageSize));

  // Round up the file size of the last segment to the page boundary iff it is
  // an executable segment to ensure that other tools don't accidentally
  // trim the instruction padding (e.g. when stripping the file).
  PhdrEntry *last = nullptr;
  for (std::unique_ptr<PhdrEntry> &p : ctx.phdrs)
    if (p->p_type == PT_LOAD)
      last = p.get();

  if (last && (last->p_flags & PF_X)) {
    last->p_filesz = alignToPowerOf2(last->p_filesz, ctx.arg.maxPageSize);
    last->p_memsz = std::max(last->p_memsz, last->p_filesz);
  }
}

namespace {
// One parallel step of writing an output section: a run of its input
// sections or compressed shards from `index` on, or part `index` of
// `synthetic`.
struct WriteTask {
  OutputSection *osec;
  SyntheticSection *synthetic;
  size_t index;

  void run() const {
    if (synthetic)
      synthetic->writeTo(osec->loc + synthetic->outSecOff, index);
    else if (LLVM_UNLIKELY(osec->compressed != nullptr))
      writeShards(
          *osec->compressed, osec->ctx.bufferStart + osec->offset, index,
          std::min<size_t>(index + shardsPerTask, osec->compressed->numShards));
    else
      osec->writeInputSections(index);
  }
  static constexpr size_t shardsPerTask = 16;
};
using WriteTasks = SmallVector<WriteTask, 0>;
} // namespace

static void addWriteTasks(WriteTasks &tasks, SyntheticSection *s) {
  for (size_t i = 0, n = s->numWriteTasks(); i != n; ++i)
    tasks.push_back({s->parent, s, i});
}

// The tasks for the input sections of os, the merged sections among them
// included; not for other synthetic sections that have tasks of their own.
static void addWriteTasks(WriteTasks &tasks, OutputSection *os) {
  size_t n = std::max<size_t>(os->getInputSections().size(), 1);
  for (size_t i = 0; i < n; i += OutputSection::writeTaskSize)
    tasks.push_back({os, nullptr, i});
  // One with a single task (tail merging) is written among the input sections.
  for (MergeSyntheticSection *ms : os->mergeSections)
    if (ms->numWriteTasks() != 1)
      addWriteTasks(tasks, ms);
}

// True if os has contents to write to `loc` (the file, or memory to compress).
static bool isWritten(const OutputSection *os) {
  return os && os->loc && os->type != SHT_NOBITS && !os->compressed;
}

// The tasks of every written section, then of its synthetic sections.
static void addWriteTasks(Ctx &ctx, WriteTasks &tasks) {
  for (OutputSection *os : ctx.outputSections)
    if (isWritten(os))
      addWriteTasks(tasks, os);
  for (SyntheticSection *s : ctx.syntheticSections)
    if (isWritten(s->parent) && s->numWriteTasks() != 1)
      addWriteTasks(tasks, s);
}

static uint64_t uncompressedSize(const OutputSection *os) {
  return os->compressed ? os->compressed->uncompressedSize : os->size();
}

// .symtab's tasks also fill .strtab and .symtab_shndx. If only some of the
// three have `loc` set, the others get memory to be written to: the result.
static SmallVector<OutputSection *, 0> addSymtabHelpers(Ctx &ctx,
                                                        WriteTasks &tasks) {
  SmallVector<OutputSection *, 0> helpers;
  SymbolTableSection *symTab = ctx.in.symTab;
  if (!symTab || !symTab->parent)
    return helpers;
  SyntheticSection *group[] = {symTab, &symTab->strTabSec, ctx.in.symTabShndx};
  size_t n = 0, numWritten = 0;
  for (SyntheticSection *s : group)
    if (s && s->parent) {
      ++n;
      numWritten += s->parent->loc != nullptr;
    }
  if (numWritten == 0 || numWritten == n)
    return helpers;
  for (SyntheticSection *s : group) {
    if (!s || !s->parent || s->parent->loc)
      continue;
    OutputSection *os = s->parent;
    os->loc = static_cast<uint8_t *>(
        mmapAnon(std::max<uint64_t>(uncompressedSize(os), 1)));
    helpers.push_back(os);
    if (s == symTab)
      addWriteTasks(tasks, s);
  }
  return helpers;
}

// lld's loop over OutputSection::maybeCompress: writes each section that is
// to be compressed to memory and compresses that, some sections at a time.
void Writer::compressSections() {
  struct Candidate {
    OutputSection *osec;
    CompressedData *data; // null: an SHF_ALLOC section, which is an error
  };
  ctx.compressing = true;
  SmallVector<Candidate, 0> cands;
  for (OutputSection *sec : ctx.outputSections) {
    DebugCompressionType ctype = DebugCompressionType::None;
    unsigned level = 0; // default compression level
    if (!(sec->flags & SHF_ALLOC) && ctx.arg.compressDebugSections &&
        sec->name.starts_with(".debug_"))
      ctype = *ctx.arg.compressDebugSections;
    for (auto &[glob, t, l] : ctx.arg.compressSections)
      if (glob.match(sec->name))
        std::tie(ctype, level) = {t, l};
    if (ctype == DebugCompressionType::None)
      continue;
    CompressedData *data = nullptr;
    if (!(sec->flags & SHF_ALLOC)) {
      data = make<CompressedData>();
      data->is64 = ctx.arg.is64;
      data->isBE = !ctx.arg.isLE;
      startCompress(*data, sec->size(), ctype, level);
      // lld's events of the section, which it writes to a buffer; the work
      // is batched below.
      TimeTraceScope timeScope("Compress sections");
      TimeTraceScope writeScope("Write sections", sec->name);
    }
    cands.push_back({sec, data});
  }

  // The sections of a batch are in memory together, uncompressed.
  constexpr uint64_t batchSize = uint64_t(256) << 20;
  WriteTasks tasks;
  SmallVector<std::pair<Candidate *, size_t>, 0> shards;
  for (Candidate *b = cands.data(), *end = b + cands.size(), *e; b != end;
       b = e) {
    tasks.clear();
    shards.clear();
    uint64_t total = 0;
    for (e = b; e != end && total < batchSize;) {
      Candidate &c = *e++;
      OutputSection *os = c.osec;
      if (!c.data || os->size() == 0)
        continue;
      os->loc = static_cast<uint8_t *>(mmapAnon(os->size()));
      if (!os->loc)
        Fatal(ctx) << "cannot allocate memory to compress " << os->name;
      // After an error finalizeSections has not done this.
      if (os->type != SHT_NOBITS && errCount(ctx) && ctx.script->active)
        os->flattenInputSections();
      for (size_t i = 0; i != c.data->numShards; ++i)
        shards.push_back({&c, i});
      total += os->size();
      // A symbol at the end of the section (__stop_foo) moves when it
      // shrinks: as in lld, the sections after it are written after that.
      if (os->usedInExpression)
        break;
    }

    addWriteTasks(ctx, tasks); // only this batch has `loc`
    SmallVector<OutputSection *, 0> helpers = addSymtabHelpers(ctx, tasks);
    // Keyed by section, then task: each section's come out with its errors.
    DeferredDiags diags;
    parallelFor(ctx, 0, tasks.size(), [&](size_t i) {
      dynRelDiagSink = nullptr;
      runDeferred(diags, uint64_t(tasks[i].osec->sectionIndex) << 32 | i,
                  [&] { tasks[i].run(); });
    });
    if (ctx.script->active)
      for (Candidate *c = b; c != e; ++c)
        if (isWritten(c->osec))
          c->osec->writeDataCommands();
    for (OutputSection *os : helpers) {
      unmapAnon(os->loc, std::max<uint64_t>(uncompressedSize(os), 1));
      os->loc = nullptr;
    }
    parallelFor(ctx, 0, shards.size(), [&](size_t i) {
      compressShard(*shards[i].first->data, shards[i].first->osec->loc,
                    shards[i].second);
    });

    for (Candidate *c = b; c != e; ++c) {
      OutputSection *os = c->osec;
      if (!c->data) {
        Err(ctx) << "--compress-sections: section '" << os->name
                 << "' with the SHF_ALLOC flag cannot be compressed";
        continue;
      }
      ctx.e.replay(diags, uint64_t(os->sectionIndex) << 32,
                   (uint64_t(os->sectionIndex) + 1) << 32);
      for (size_t i = 0; c->data->deflateInitError && i != c->data->numShards;
           ++i)
        Err(ctx) << "--compress-sections: deflateInit2 returned "
                 << c->data->deflateInitError;
      // lld: the alignment of the compressed contents, also if the section
      // stays as it is.
      os->addralign = 1;
      if (os->loc) {
        unmapAnon(os->loc, os->size());
        os->loc = nullptr;
      }
      if (!finishCompress(*c->data))
        continue;
      os->compressed = c->data;
      os->setSize(c->data->compressedSize);
      os->flags |= SHF_COMPRESSED;
    }
  }
}

// The file ranges of the output sections, sorted, if two of them overlap (a
// script with --no-check-sections or --noinhibit-exec); else empty.
static SmallVector<std::pair<uint64_t, uint64_t>, 0>
getOverlappingFileRanges(Ctx &ctx) {
  auto written = [&](const OutputSection *os) { return hasFileBytes(ctx, os); };
  SmallVector<std::pair<uint64_t, uint64_t>, 0> ranges;
  uint64_t end = 0;
  bool ascending = true;
  for (const OutputSection *os : ctx.outputSections)
    if (written(os)) {
      ascending &= os->offset >= end;
      end = os->offset + os->size();
    }
  if (LLVM_LIKELY(ascending))
    return ranges;
  for (const OutputSection *os : ctx.outputSections)
    if (written(os))
      ranges.push_back({os->offset, os->offset + os->size()});
  std::sort(ranges.begin(), ranges.end());
  for (size_t i = 1; i < ranges.size(); ++i)
    if (ranges[i].first < ranges[i - 1].second)
      return ranges;
  ranges.clear();
  return ranges;
}

// Clears what no write task of input sections writes: the headers, the
// padding between output sections and most of the linker's own sections.
void Writer::zeroReusedOutput() {
  Timer t("zero");
  SmallVector<std::pair<uint64_t, uint64_t>, 0> ranges;
  if (ctx.arg.oFormatBinary || !getOverlappingFileRanges(ctx).empty()) {
    ranges.push_back({0, fileSize});
  } else {
    uint64_t end = 0;
    for (const OutputSection *os : ctx.outputSections) {
      if (!hasFileBytes(ctx, os))
        continue;
      ranges.push_back({end, os->offset});
      end = os->offset + os->size();
    }
    ranges.push_back({end, fileSize});
    auto add = [&](const SyntheticSection *s) {
      const OutputSection *os = s->parent;
      if (os && hasFileBytes(ctx, os) && !os->compressed)
        ranges.push_back(
            {os->offset + s->outSecOff, os->offset + s->outSecOff + s->size});
    };
    // The large ones write every byte of theirs: .eh_frame, .symtab with
    // .strtab, merged sections without alignment padding.
    SymbolTableSection *symTab = ctx.in.symTab;
    for (SyntheticSection *s : ctx.syntheticSections)
      if (s != ctx.in.ehFrame && s != symTab &&
          !(symTab && s == &symTab->strTabSec))
        add(s);
    for (OutputSection *os : ctx.outputSections)
      for (MergeSyntheticSection *ms : os->mergeSections)
        if (ms->addralign() != 1)
          add(ms);
  }
  constexpr uint64_t chunkSize = 256 << 10;
  SmallVector<std::pair<uint64_t, uint64_t>, 0> chunks;
  for (auto [b, e] : ranges)
    for (; b < e; b += chunkSize)
      chunks.push_back({b, std::min(e, b + chunkSize)});
  parallelFor(ctx, 0, chunks.size(), [&](size_t i) {
    memset(ctx.bufferStart + chunks[i].first, 0,
           chunks[i].second - chunks[i].first);
  });
}

// Write section contents to a mmap'ed file: one flat task list of runs of
// input sections and of the independent parts of synthetic sections.
void Writer::writeSections() {
  TimeTraceScope timeScope("Write sections");
  // --time-trace: lld has an event per output section, the relocation
  // sections first; here one list of tasks writes them all.
  if (LLVM_UNLIKELY(timeTraceProfilerEnabled()))
    for (bool rel : {true, false})
      for (OutputSection *sec : ctx.outputSections)
        if (isStaticRelSecType(sec->type) == rel)
          TimeTraceScope timeScope("Write sections", sec->name);
  WriteTasks tasks;
  for (OutputSection *os : ctx.outputSections) {
    // --oformat binary writes the SHF_ALLOC sections only.
    if (ctx.arg.oFormatBinary && !(os->flags & SHF_ALLOC))
      continue;
    uint8_t *loc = ctx.bufferStart + os->offset;
    if (os->type != SHT_NOBITS && LLVM_UNLIKELY(os->compressed != nullptr)) {
      writeChdr(*os->compressed, loc);
      for (size_t i = 0; i < os->compressed->numShards;
           i += WriteTask::shardsPerTask)
        tasks.push_back({os, nullptr, i});
      continue;
    }
    os->loc = loc;
  }
  addWriteTasks(ctx, tasks);
  // What these tasks write lld wrote before compressing, and not again:
  // their diagnostics are dropped.
  const size_t numTasks = tasks.size();
  if (LLVM_UNLIKELY(ctx.compressing))
    addSymtabHelpers(ctx, tasks);

  // The relocation apply writes the dynamic relocations of input sections.
  for (RelocationSection *r : {ctx.in.relaDyn, ctx.in.relaPlt}) {
    if (!r->isNeeded() || !r->isWrittenInPlace())
      continue;
    if (r->parent && r->parent->loc && r->parent->type != SHT_NOBITS)
      r->setBuf(r->parent->loc + r->outSecOff);
    else
      // A script discarded the section or made it NOBITS: the apply still
      // writes its records somewhere.
      r->setBuf(static_cast<uint8_t *>(
          mmapAnon(std::max<uint64_t>(r->numEntries() * r->relEntSize, 1))));
  }

  // Keys: in -r or --emit-relocs mode lld writes the relocation sections
  // first; the diagnostics of tasks beyond numTasks are dropped.
  DeferredDiags diags;
  auto key = [&](size_t i) -> uint64_t {
    if (i >= numTasks)
      return UINT64_MAX;
    return uint64_t(!ctx.arg.copyRelocs ||
                    !isStaticRelSecType(tasks[i].osec->type))
               << 32 |
           i;
  };
  // lld computes the addends of .rela.dyn first: so are their diagnostics.
  // The Android packing has reported them when it computed its contents.
  DeferredDiags dynDiags;
  auto runTask = [&](size_t i) {
    dynRelDiagSink = ctx.hasDynsym ? &dynDiags : nullptr;
    runDeferred(diags, key(i), [&] { tasks[i].run(); });
  };
  EhFrameHeader *hdr = ctx.in.ehFrameHdr;
  if (hdr && !(hdr->parent && hdr->parent->loc && hdr->isNeeded()))
    hdr = nullptr;
  auto ranges = getOverlappingFileRanges(ctx);
  const bool overlap = !ranges.empty();
  if (LLVM_LIKELY(!overlap)) {
    parallelFor(ctx, 0, tasks.size(), runTask);
  } else {
    // The apply of other sections writes the records of these two: lld's
    // order of the bytes is not reproduced if one of them is overlapped.
    for (RelocationSection *r : {ctx.in.relaDyn, ctx.in.relaPlt}) {
      if (!r->isNeeded() || !r->isWrittenInPlace() || !r->parent ||
          !r->parent->loc || r->parent->type == SHT_NOBITS ||
          r->numEntries() == r->relocs.size() + r->relativeRelocs.size())
        continue;
      uint64_t begin = r->parent->offset, end = begin + r->parent->size();
      size_t n = 0;
      for (auto [b, e] : ranges)
        n += b < end && begin < e;
      if (n > 1)
        ErrAlways(ctx) << "a " << r->name()
                       << " that overlaps another section is not supported yet";
    }
    // lld at --threads=1 writes one output section after another, the
    // relocation sections first: where two overlap, the later bytes stay.
    SmallVector<uint32_t, 0> order(tasks.size());
    for (uint32_t i = 0; i != order.size(); ++i)
      order[i] = i;
    auto rank = [&](uint32_t i) {
      const OutputSection *os = tasks[i].osec;
      return std::pair(!isStaticRelSecType(os->type), os->sectionIndex);
    };
    std::stable_sort(order.begin(), order.end(),
                     [&](uint32_t a, uint32_t b) { return rank(a) < rank(b); });
    for (size_t b = 0, e, n = order.size(); b != n; b = e) {
      OutputSection *os = tasks[order[b]].osec;
      for (e = b + 1; e != n && tasks[order[e]].osec == os;)
        ++e;
      parallelFor(ctx, b, e, [&](size_t i) { runTask(order[i]); });
      if (ctx.script->active && isWritten(os))
        os->writeDataCommands();
      // lld's EhFrameSection::writeTo ends with the header.
      if (hdr && os == ctx.in.ehFrame->parent) {
        hdr->writeTo(hdr->parent->loc + hdr->outSecOff, 0);
        hdr = nullptr;
      }
    }
  }
  tasks.resize(numTasks);
  if (ctx.in.relaDyn->isWrittenInPlace())
    ctx.e.replay(dynDiags);
  ctx.e.replay(diags, 0, UINT64_MAX);

  // lld converts each executable input section as it writes it.
  if (LLVM_UNLIKELY(ctx.arg.armBe8) && !ctx.arg.isLE)
    convertArmInstructionsToBE8(ctx);

  // BYTE(), SHORT(), LONG() and QUAD() overwrite what the tasks filled in.
  if (ctx.script->active && !overlap)
    for (OutputSection *os : ctx.outputSections)
      if (isWritten(os))
        os->writeDataCommands();

  // Serial: needs every dynamic relocation the tasks wrote.
  ctx.in.relaDyn->sortRelocs();
  ctx.in.relaPlt->sortRelocs();

  // Serial: it needs nothing the tasks wrote, only the final addresses.
  if (hdr)
    hdr->writeTo(hdr->parent->loc + hdr->outSecOff, 0);
}

void Writer::writeBuildId() {
  BuildIdSection *sec = ctx.in.buildId;
  if (!sec || !sec->parent)
    return;
  Timer t("buildid");
  uint8_t *hashBuf = ctx.bufferStart + sec->parent->offset + sec->outSecOff +
                     BuildIdSection::headerSize;

  if (ctx.arg.buildId == BuildIdKind::Hexstring) {
    memcpy(hashBuf, ctx.arg.buildIdVector.data(), sec->hashSize());
    return;
  }

  // Compute a hash of all sections of the output file. md5 and sha1 only
  // name the lengths: as in lld both are BLAKE3.
  uint8_t buildId[20];
  MutableArrayRef<uint8_t> output(buildId, sec->hashSize());
  ArrayRef<uint8_t> input{ctx.bufferStart, size_t(fileSize)};
  switch (ctx.arg.buildId) {
  case BuildIdKind::Fast:
    computeHash(ctx, output, input, hashFast);
    break;
  case BuildIdKind::Md5:
    computeHash(ctx, output, input, hashMd5);
    break;
  case BuildIdKind::Sha1:
    computeHash(ctx, output, input, hashSha1);
    break;
  case BuildIdKind::Uuid:
    if (auto ec = getRandomBytes(buildId, output.size()))
      ErrAlways(ctx) << "entropy source failure: " << ec.message();
    break;
  default:
    llvm_unreachable("unknown BuildIdKind");
  }
  memcpy(hashBuf, buildId, output.size());
}

// Lays out the input sections of one command from `dot` on and returns the
// end. Long runs are laid out in parallel, in chunks of 1024 sections.
uint64_t elf::assignInputOffsets(OutputSection &sec,
                                 MutableArrayRef<InputSection *> secs,
                                 uint64_t dot) {
  Ctx &ctx = sec.ctx;
  constexpr size_t chunkSize = 1024;
  const size_t n = secs.size();
  auto serial = [&] {
    for (InputSection *isec : secs) {
      dot = alignToPowerOf2(dot, uint64_t(1) << isec->p2align);
      isec->outSecOff = dot - sec.addr;
      dot += isec->size;
    }
    return dot;
  };
  // Offsets can stand in for addresses only if the section start is aligned.
  if (n < 2 * chunkSize || sec.addr % sec.addralign != 0)
    return serial();

  // From the first section of a chunk's largest alignment on, offsets
  // relative to that section do not depend on where the chunk starts.
  struct Chunk {
    size_t first;
    uint64_t align;
    uint64_t size;
    uint64_t start;
  };
  const size_t numChunks = (n + chunkSize - 1) / chunkSize;
  SmallVector<Chunk, 0> chunks(numChunks);
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    size_t begin = c * chunkSize, end = std::min(begin + chunkSize, n);
    size_t first = begin;
    for (size_t i = begin + 1; i != end; ++i)
      if (secs[i]->p2align > secs[first]->p2align)
        first = i;
    uint64_t off = 0;
    for (size_t i = first; i != end; ++i) {
      InputSection *isec = secs[i];
      off = alignToPowerOf2(off, uint64_t(1) << isec->p2align);
      isec->outSecOff = off;
      off += isec->size;
    }
    chunks[c] = {first, uint64_t(1) << secs[first]->p2align, off, 0};
  });
  // A ThunkSection may be aligned more than its output section.
  uint64_t maxAlign = 1;
  for (const Chunk &c : chunks)
    maxAlign = std::max(maxAlign, c.align);
  if (LLVM_UNLIKELY(sec.addr & (maxAlign - 1)))
    return serial();
  // Serial: the few sections before each chunk's anchor, and its start.
  uint64_t off = dot - sec.addr;
  for (size_t c = 0; c != numChunks; ++c) {
    for (size_t i = c * chunkSize; i != chunks[c].first; ++i) {
      InputSection *isec = secs[i];
      off = alignToPowerOf2(off, uint64_t(1) << isec->p2align);
      isec->outSecOff = off;
      off += isec->size;
    }
    off = alignToPowerOf2(off, chunks[c].align);
    chunks[c].start = off;
    off += chunks[c].size;
  }
  parallelFor(ctx, 0, numChunks, [&](size_t c) {
    size_t end = std::min((c + 1) * chunkSize, n);
    uint64_t start = chunks[c].start;
    for (size_t i = chunks[c].first; i != end; ++i)
      secs[i]->outSecOff += start;
  });
  return sec.addr + off;
}
