//===- Plugin.cpp - auld-lto.so: LLVM's LTO behind src/LTOPlugin.h --------===//

// The only translation unit with LLVM headers: the parts of lld/ELF/LTO.cpp
// and BitcodeFile that call LLVM. Symbol resolution is auld's (src/LTO.cpp).
#include "../src/LTOPlugin.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/BinaryFormat/ELF.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/CodeGen/CommandFlags.h"
#include "llvm/DTLTO/DTLTO.h"
#include "llvm/IR/DiagnosticInfo.h"
#include "llvm/IR/DiagnosticPrinter.h"
#include "llvm/IR/GlobalValue.h"
#include "llvm/IR/ModuleSummaryIndex.h"
#include "llvm/LTO/Config.h"
#include "llvm/LTO/LTO.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Support/CachePruning.h"
#include "llvm/Support/Caching.h"
#include "llvm/Support/CodeGen.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/ManagedStatic.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/StringSaver.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/Threading.h"
#include "llvm/Support/TimeProfiler.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include <memory>
#include <mutex>
#include <string>
#include <vector>

using namespace llvm;
using namespace llvm::ELF;

namespace {
const LtoHost *host;
cl::LibraryOptionsContext libraryOptions;
BumpPtrAllocator alloc;
StringSaver saver(alloc);
// lld's ctx.uniqueSaver: LTO keeps the symbol names (KeepSymbolNameCopies is
// false) after it frees an input.
UniqueStringSaver uniqueSaver(alloc);
std::mutex saverMu;

StringRef toRef(LtoStr s) { return {s.data, s.size}; }
LtoStr toStr(StringRef s) { return {s.data(), s.size()}; }
LtoStr save(StringRef s) {
  std::lock_guard<std::mutex> lock(saverMu);
  return toStr(saver.save(s));
}
LtoStrList saveList(ArrayRef<StringRef> v) {
  std::lock_guard<std::mutex> lock(saverMu);
  LtoStr *p = alloc.Allocate<LtoStr>(v.size());
  for (size_t i = 0; i != v.size(); ++i)
    p[i] = toStr(saver.save(v[i]));
  return {p, v.size()};
}
std::vector<std::string> toVector(LtoStrList l) {
  std::vector<std::string> v;
  for (size_t i = 0; i != l.size; ++i)
    v.emplace_back(toRef(l.data[i]));
  return v;
}
SmallVector<StringRef, 0> toRefs(LtoStrList l) {
  SmallVector<StringRef, 0> v;
  for (size_t i = 0; i != l.size; ++i)
    v.push_back(toRef(l.data[i]));
  return v;
}

void report(LtoDiagKind kind, const Twine &msg) {
  std::string s = msg.str();
  host->diag(host->ctx, kind, toStr(s));
}
void error(const Twine &msg) { report(LtoDiagError, msg); }
void checkError(Error e) {
  handleAllErrors(std::move(e),
                  [&](ErrorInfoBase &eib) { error(eib.message()); });
}
template <class T> T check(Expected<T> e, const Twine &prefix = "") {
  if (!e)
    report(LtoDiagFatal, prefix + toString(e.takeError()));
  return std::move(*e);
}

// lld::diagnosticHandler.
void diagnosticHandler(const DiagnosticInfo &di) {
  SmallString<128> s;
  raw_svector_ostream os(s);
  DiagnosticPrinterRawOStream dp(os);
  // For an inline asm diagnostic, prepend the module name to get something like
  // "$module <inline asm>:1:5: ".
  if (auto *dism = dyn_cast<DiagnosticInfoSrcMgr>(&di))
    if (dism->isInlineAsmDiag())
      os << dism->getModuleName() << ' ';
  di.print(dp);
  switch (di.getSeverity()) {
  case DS_Error:
    report(LtoDiagError, s);
    break;
  case DS_Warning:
    report(LtoDiagWarning, s);
    break;
  case DS_Remark:
  case DS_Note:
    report(LtoDiagMessage, s);
    break;
  }
}

// lld::openFile, openLTOOutputFile and saveBuffer.
std::unique_ptr<raw_fd_ostream> openFile(StringRef file) {
  std::error_code ec;
  auto ret =
      std::make_unique<raw_fd_ostream>(file, ec, sys::fs::OpenFlags::OF_None);
  if (ec) {
    error("cannot open " + file + ": " + ec.message());
    return nullptr;
  }
  return ret;
}
std::unique_ptr<raw_fd_ostream> openLTOOutputFile(StringRef file) {
  std::error_code ec;
  std::unique_ptr<raw_fd_ostream> fs =
      std::make_unique<raw_fd_stream>(file, ec);
  if (!ec)
    return fs;
  return openFile(file);
}
void saveBuffer(StringRef buffer, const Twine &path) {
  std::error_code ec;
  raw_fd_ostream os(path.str(), ec, sys::fs::OpenFlags::OF_None);
  if (ec)
    error("cannot create " + path + ": " + ec.message());
  os << buffer;
}

uint8_t mapVisibility(GlobalValue::VisibilityTypes gvVisibility) {
  switch (gvVisibility) {
  case GlobalValue::DefaultVisibility:
    return STV_DEFAULT;
  case GlobalValue::HiddenVisibility:
    return STV_HIDDEN;
  case GlobalValue::ProtectedVisibility:
    return STV_PROTECTED;
  }
  llvm_unreachable("unknown visibility");
}

// lld's getBitcodeMachineKind, with EM_NONE where lld reports the triple.
uint16_t getBitcodeMachineKind(const Triple &t) {
  switch (t.getArch()) {
  case Triple::aarch64:
  case Triple::aarch64_be:
    return EM_AARCH64;
  case Triple::amdgpu:
    return EM_AMDGPU;
  case Triple::arm:
  case Triple::armeb:
  case Triple::thumb:
  case Triple::thumbeb:
    return EM_ARM;
  case Triple::avr:
    return EM_AVR;
  case Triple::hexagon:
    return EM_HEXAGON;
  case Triple::loongarch32:
  case Triple::loongarch64:
    return EM_LOONGARCH;
  case Triple::mips:
  case Triple::mipsel:
  case Triple::mips64:
  case Triple::mips64el:
    return EM_MIPS;
  case Triple::msp430:
    return EM_MSP430;
  case Triple::ppc:
  case Triple::ppcle:
    return EM_PPC;
  case Triple::ppc64:
  case Triple::ppc64le:
    return EM_PPC64;
  case Triple::riscv32:
  case Triple::riscv64:
    return EM_RISCV;
  case Triple::sparcv9:
    return EM_SPARCV9;
  case Triple::systemz:
    return EM_S390;
  case Triple::x86:
    return t.isOSIAMCU() ? EM_IAMCU : EM_386;
  case Triple::x86_64:
    return EM_X86_64;
  case Triple::nvptx:
  case Triple::nvptx64:
    return EM_CUDA;
  default:
    return EM_NONE;
  }
}

uint8_t getOsAbi(const Triple &t) {
  switch (t.getOS()) {
  case Triple::AMDHSA:
    return ELFOSABI_AMDGPU_HSA;
  case Triple::AMDPAL:
    return ELFOSABI_AMDGPU_PAL;
  case Triple::Mesa3D:
    return ELFOSABI_AMDGPU_MESA3D;
  default:
    return ELFOSABI_NONE;
  }
}
} // namespace

// lld's BitcodeFile::obj, and what auld reads of it.
struct LtoInput {
  std::unique_ptr<lto::InputFile> obj;
  std::vector<LtoSymbol> symbols;
  std::vector<LtoComdat> comdats;
  std::vector<LtoStr> deplibs;
};

namespace {
// lld initializes the targets of its build. The native one comes first and
// alone, so that an x86-64 link registers what a host-only lld registers.
void init(const LtoHost *h) {
  host = h;
  InitializeNativeTarget();
  InitializeNativeTargetAsmPrinter();
  InitializeNativeTargetAsmParser();
}

bool allTargets = false;
void initializeAllTargets() {
  if (allTargets)
    return;
  allTargets = true;
  InitializeAllTargets();
  InitializeAllTargetMCs();
  InitializeAllAsmPrinters();
  InitializeAllAsmParsers();
}

bool parseOption(LtoStr progName, LtoStr opt, LtoStr *err) {
  static std::string s;
  std::string prog(toRef(progName)), o(toRef(opt));
  const char *argv[] = {prog.c_str(), o.c_str()};
  // An option of another target needs that target.
  for (int i = 0; i != 2; ++i) {
    s.clear();
    raw_string_ostream os(s);
    if (cl::parseCommandLineOptions(libraryOptions, codegen::getToolOptions(),
                                    argv, "", &os))
      return true;
    if (allTargets)
      break;
    initializeAllTargets();
  }
  s = StringRef(s).trim().str();
  *err = toStr(s);
  return false;
}

LtoInput *createInput(LtoStr buffer, LtoStr name, LtoStr archivePath,
                      LtoStr memberName, bool fatLTOObject, LtoInputInfo *info,
                      LtoStr *err) {
  static thread_local std::string errStr;
  auto in = std::make_unique<LtoInput>();
  // lld creates its inputs under a lock.
  static std::mutex mu;
  std::lock_guard<std::mutex> lock(mu);
  // Reading module asm needs the target.
  MemoryBufferRef mb(toRef(buffer), toRef(name));
  if (Expected<std::string> t = getBitcodeTargetTriple(mb)) {
    std::string lookupErr;
    if (!TargetRegistry::lookupTarget(Triple(*t), lookupErr))
      initializeAllTargets();
  } else {
    consumeError(t.takeError());
  }
  Expected<std::unique_ptr<lto::InputFile>> objOrErr =
      lto::InputFile::create(mb);
  if (!objOrErr) {
    errStr = toString(objOrErr.takeError());
    *err = toStr(errStr);
    return nullptr;
  }
  in->obj = std::move(*objOrErr);
  lto::InputFile &obj = *in->obj;
  obj.setArchivePathAndName(toRef(archivePath), toRef(memberName));
  if (fatLTOObject)
    obj.fatLTOObject(true);

  Triple t(obj.getTargetTriple());
  info->triple = save(obj.getTargetTriple());
  info->emachine = getBitcodeMachineKind(t);
  info->osabi = getOsAbi(t);
  info->is64 = t.isArch64Bit();
  info->isLE = t.isLittleEndian();

  for (const lto::InputFile::Symbol &s : obj.symbols()) {
    {
      std::lock_guard<std::mutex> lock(saverMu);
      s.Name = uniqueSaver.save(s.getName());
    }
    LtoSymbol &r = in->symbols.emplace_back();
    r.name = toStr(s.getName());
    r.sectionName = save(s.getSectionName());
    r.flags = (s.isUndefined() ? LtoSymUndefined : 0) |
              (s.isWeak() ? LtoSymWeak : 0) |
              (s.isCommon() ? LtoSymCommon : 0) | (s.isTLS() ? LtoSymTLS : 0) |
              (s.canBeOmittedFromSymbolTable() ? LtoSymCanOmit : 0);
    r.visibility = mapVisibility(s.getVisibility());
    r.comdatIndex = s.getComdatIndex();
    r.commonSize = s.isCommon() ? s.getCommonSize() : 0;
    r.commonAlign = s.isCommon() ? s.getCommonAlignment() : 0;
  }
  for (std::pair<StringRef, Comdat::SelectionKind> c : obj.getComdatTable())
    in->comdats.push_back({save(c.first), c.second == Comdat::NoDeduplicate});
  for (StringRef l : obj.getDependentLibraries())
    in->deplibs.push_back(save(l));
  info->symbols = in->symbols.data();
  info->numSymbols = in->symbols.size();
  info->comdats = in->comdats.data();
  info->numComdats = in->comdats.size();
  info->dependentLibraries = in->deplibs.data();
  info->numDependentLibraries = in->deplibs.size();
  return in.release();
}

LtoStrList getRuntimeLibcallSymbols(LtoStr triple) {
  SmallVector<StringRef, 0> v;
  for (const char *s :
       lto::LTO::getRuntimeLibcallSymbols(Triple(toRef(triple))))
    v.push_back(s);
  return saveList(v);
}

LtoStrList getLibFuncSymbols(LtoStr triple) {
  BumpPtrAllocator a;
  StringSaver s(a);
  return saveList(lto::LTO::getLibFuncSymbols(Triple(toRef(triple)), s));
}

bool checkCachePolicy(LtoStr policy, LtoStr *err) {
  Expected<CachePruningPolicy> p = parseCachePruningPolicy(toRef(policy));
  if (p)
    return true;
  *err = save(toString(p.takeError()));
  return false;
}
} // namespace

// lld's BitcodeCompiler.
struct LtoCompiler {
  const LtoConfig &cfg;
  std::unique_ptr<lto::LTO> ltoObj;
  // An array of (module name, native relocatable file content) pairs.
  SmallVector<std::pair<std::string, SmallString<0>>, 0> buf;
  std::vector<std::unique_ptr<MemoryBuffer>> files;
  SmallVector<std::string, 0> filenames;
  std::unique_ptr<raw_fd_ostream> indexFile;
  DenseSet<StringRef> thinIndices;
  // DTLTO keeps references to these.
  SmallVector<StringRef, 0> dtltoDistributorArgs, dtltoCompilerPrependArgs,
      dtltoCompilerArgs;
  std::vector<LtoObject> objects;
  // lld's !ctx.bitcodeFiles.empty().
  bool added = false;

  LtoCompiler(const LtoConfig &cfg);
  lto::Config createConfig();
  size_t compile(ArrayRef<LtoInput *> lazyInputs, const LtoObject **out);
};

namespace {
AddBufferFn createAddBufferFn(std::vector<std::unique_ptr<MemoryBuffer>> &files,
                              SmallVectorImpl<std::string> &filenames) {
  return [&files, &filenames](unsigned task, const Twine &moduleName,
                              std::unique_ptr<MemoryBuffer> mb) {
    files[task] = std::move(mb);
    filenames[task] = moduleName.str();
  };
}

std::string getThinLTOOutputFile(const LtoConfig &cfg, StringRef modulePath) {
  return lto::getThinLTOOutputFile(modulePath,
                                   toRef(cfg.thinLTOPrefixReplaceOld),
                                   toRef(cfg.thinLTOPrefixReplaceNew));
}

std::string replaceThinLTOSuffix(const LtoConfig &cfg, StringRef path) {
  if (path.consume_back(toRef(cfg.thinLTOObjectSuffixReplaceOld)))
    return (path + toRef(cfg.thinLTOObjectSuffixReplaceNew)).str();
  return std::string(path);
}
} // namespace

lto::Config LtoCompiler::createConfig() {
  lto::Config c;
  c.LibraryOptions = &libraryOptions;

  // LLD supports the new relocations and address-significance tables.
  c.Options = codegen::getTargetOptions(libraryOptions, Triple());
  c.Options.EmitAddrsig = true;
  c.MllvmArgs = toVector(cfg.mllvmOpts);

  // Always emit a section per function/datum with LTO.
  c.Options.FunctionSections = true;
  c.Options.DataSections = true;

  // Check if basic block sections must be used.
  StringRef bbSections = toRef(cfg.ltoBasicBlockSections);
  if (!bbSections.empty()) {
    if (bbSections == "all") {
      c.Options.BBSections = BasicBlockSection::All;
    } else if (bbSections == "labels") {
      c.Options.BBAddrMap = true;
      report(LtoDiagWarning,
             "'--lto-basic-block-sections=labels' is deprecated; Please use "
             "'--lto-basic-block-address-map' instead");
    } else if (bbSections == "none") {
      c.Options.BBSections = BasicBlockSection::None;
    } else {
      ErrorOr<std::unique_ptr<MemoryBuffer>> mbOrErr =
          MemoryBuffer::getFile(bbSections);
      if (!mbOrErr) {
        error("cannot open " + bbSections + ":" + mbOrErr.getError().message());
      } else {
        c.Options.BBSectionsFuncListBuf = std::move(*mbOrErr);
        c.Options.BBSections = BasicBlockSection::List;
      }
    }
  }

  c.Options.BBAddrMap = cfg.ltoBBAddrMap;
  c.Options.UniqueBasicBlockSectionNames = cfg.ltoUniqueBasicBlockSectionNames;

  if (auto relocModel = codegen::getExplicitRelocModel(libraryOptions))
    c.RelocModel = *relocModel;
  else if (cfg.relocatable)
    c.RelocModel = std::nullopt;
  else if (cfg.isPic)
    c.RelocModel = Reloc::PIC_;
  else
    c.RelocModel = Reloc::Static;

  c.CodeModel = codegen::getExplicitCodeModel(libraryOptions);
  c.DisableVerify = cfg.disableVerify;
  c.DiagHandler = diagnosticHandler;
  c.OptLevel = cfg.ltoo;
  c.CPU = codegen::getCPUStr(libraryOptions);
  c.MAttrs = codegen::getMAttrs(libraryOptions);
  c.CGOptLevel = *CodeGenOpt::getLevel(cfg.ltoCgo);

  c.PTO.LoopVectorization = c.OptLevel > 1;
  c.PTO.SLPVectorization = c.OptLevel > 1;

  // Set up a custom pipeline if we've been asked to.
  c.OptPipeline = std::string(toRef(cfg.ltoNewPmPasses));
  c.AAPipeline = std::string(toRef(cfg.ltoAAPipeline));

  // Set up optimization remarks if we've been asked to.
  c.RemarksFilename = std::string(toRef(cfg.optRemarksFilename));
  c.RemarksPasses = std::string(toRef(cfg.optRemarksPasses));
  c.RemarksWithHotness = cfg.optRemarksWithHotness;
  if (cfg.hasOptRemarksHotnessThreshold)
    c.RemarksHotnessThreshold = cfg.optRemarksHotnessThreshold;
  else
    c.RemarksHotnessThreshold = std::nullopt;
  c.RemarksFormat = std::string(toRef(cfg.optRemarksFormat));

  // Set up output file to emit statistics.
  c.StatsFile = std::string(toRef(cfg.optStatsFilename));

  c.SampleProfile = std::string(toRef(cfg.ltoSampleProfile));
  c.PassPluginFilenames = toVector(cfg.passPlugins);
  c.PassPluginArgs = toVector(cfg.passPluginArgs);
  c.DebugPassManager = cfg.ltoDebugPassManager;
  c.DwoDir = std::string(toRef(cfg.dwoDir));

  c.HasWholeProgramVisibility = cfg.ltoWholeProgramVisibility;
  c.ValidateAllVtablesHaveTypeInfos = cfg.ltoValidateAllVtablesHaveTypeInfos;
  c.AllVtablesHaveTypeInfos = cfg.ltoAllVtablesHaveTypeInfos;
  c.AlwaysEmitRegularLTOObj = cfg.ltoObjPath.size != 0;
  c.KeepSymbolNameCopies = false;

  c.ThinLTOModulesToCompile = toVector(cfg.thinLTOModulesToCompile);

  // auld applies the granularity to the events it imports.
  c.TimeTraceEnabled = cfg.timeTraceEnabled;
  c.TimeTraceGranularity = 0;

  c.CSIRProfile = std::string(toRef(cfg.ltoCSProfileFile));
  c.RunCSIRInstr = cfg.ltoCSProfileGenerate;
  c.PGOWarnMismatch = cfg.ltoPGOWarnMismatch;

  if (cfg.emitLLVM) {
    StringRef out = toRef(cfg.outputFile);
    c.PreCodeGenModuleHook = [out](size_t task, const Module &m) {
      if (std::unique_ptr<raw_fd_ostream> os = openLTOOutputFile(out))
        WriteBitcodeToFile(m, *os, false);
      return false;
    };
  }

  if (cfg.ltoEmitAsm) {
    c.CGFileType = CodeGenFileType::AssemblyFile;
    c.Options.MCOptions.AsmVerbose = true;
  }

  if (cfg.thinLTOIndexOnly)
    c.PostRegularLTOLinkHook = [] { host->markBuffersAsDontNeed(host->ctx); };

  if (cfg.saveTempsArgs.size) {
    DenseSet<StringRef> saveTempsArgs(from_range, toRefs(cfg.saveTempsArgs));
    checkError(c.addSaveTemps(toRef(cfg.outputFile).str() + ".",
                              /*UseInputModulePath*/ true, saveTempsArgs));
  }
  return c;
}

// An event "auld-lto clock" that began in the microsecond anchorUs of
// CLOCK_MONOTONIC (steady_clock): it maps LLVM's "ts" values to that clock.
static constexpr const char *anchorName = "auld-lto clock";
static uint64_t anchorUs;

static uint64_t nowUs() {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

LtoCompiler::LtoCompiler(const LtoConfig &cfg) : cfg(cfg) {
  if (cfg.timeTraceEnabled && !timeTraceProfilerEnabled()) {
    timeTraceProfilerInitialize(0, "auld-lto");
    // Again until the anchor's microsecond is known; the last one counts.
    for (int i = 0; i != 1000; ++i) {
      anchorUs = nowUs();
      timeTraceProfilerBegin(anchorName, "");
      uint64_t after = nowUs();
      timeTraceProfilerEnd();
      if (after == anchorUs)
        break;
    }
  }

  // Initialize indexFile.
  if (cfg.thinLTOIndexOnlyArg.size)
    indexFile = openFile(toRef(cfg.thinLTOIndexOnlyArg));

  // Initialize ltoObj.
  lto::ThinBackend backend;
  auto onIndexWrite = [&](StringRef s) { thinIndices.erase(s); };
  StringRef jobs = toRef(cfg.thinLTOJobs);
  if (cfg.thinLTOIndexOnly) {
    backend = lto::createWriteIndexesThinBackend(
        llvm::hardware_concurrency(jobs),
        std::string(toRef(cfg.thinLTOPrefixReplaceOld)),
        std::string(toRef(cfg.thinLTOPrefixReplaceNew)),
        std::string(toRef(cfg.thinLTOPrefixReplaceNativeObject)),
        cfg.thinLTOEmitImportsFiles, indexFile.get(), onIndexWrite);
  } else {
    backend = lto::createInProcessThinBackend(
        llvm::heavyweight_hardware_concurrency(jobs), onIndexWrite,
        cfg.thinLTOEmitIndexFiles, cfg.thinLTOEmitImportsFiles);
  }

  // By LtoKind.
  constexpr lto::LTO::LTOKind ltoModes[] = {
      lto::LTO::LTOKind::LTOK_UnifiedThin,
      lto::LTO::LTOKind::LTOK_UnifiedRegular, lto::LTO::LTOKind::LTOK_Default};
  static_assert(LtoKindDefault == 2);

  if (!cfg.dtltoDistributor.size)
    ltoObj = std::make_unique<lto::LTO>(
        createConfig(), backend, cfg.ltoPartitions, ltoModes[cfg.ltoKind]);
  else {
    dtltoDistributorArgs = toRefs(cfg.dtltoDistributorArgs);
    dtltoCompilerPrependArgs = toRefs(cfg.dtltoCompilerPrependArgs);
    dtltoCompilerArgs = toRefs(cfg.dtltoCompilerArgs);
    ltoObj = std::make_unique<lto::DTLTO>(
        createConfig(), cfg.ltoPartitions, ltoModes[cfg.ltoKind], onIndexWrite,
        cfg.thinLTOEmitIndexFiles, cfg.thinLTOEmitImportsFiles,
        toRef(cfg.outputFile), toRef(cfg.dtltoDistributor),
        dtltoDistributorArgs, toRef(cfg.dtltoCompiler),
        dtltoCompilerPrependArgs, dtltoCompilerArgs,
        createAddBufferFn(files, filenames), cfg.saveTempsArgs.size != 0);
  }
}

// Empty index files for the lazy bitcode files that were not linked
// (distributed build systems depend on them).
static void thinLTOCreateEmptyIndexFiles(const LtoConfig &cfg,
                                         ArrayRef<LtoInput *> lazyInputs) {
  for (LtoInput *in : lazyInputs) {
    std::string path = replaceThinLTOSuffix(
        cfg, getThinLTOOutputFile(cfg, in->obj->getName()));
    std::unique_ptr<raw_fd_ostream> os = openFile(path + ".thinlto.bc");
    if (!os)
      continue;

    ModuleSummaryIndex m(/*HaveGVs*/ false);
    m.setSkipModuleByDistributedBackend();
    writeIndexToFile(m, *os);
    if (cfg.thinLTOEmitImportsFiles)
      openFile(path + ".imports");
  }
}

// Merge all the bitcode files we have seen, codegen the result
// and return the resulting ObjectFile(s).
size_t LtoCompiler::compile(ArrayRef<LtoInput *> lazyInputs,
                            const LtoObject **out) {
  unsigned maxTasks = ltoObj->getMaxTasks();
  buf.resize(maxTasks);
  files.resize(maxTasks);
  filenames.resize(maxTasks);

  // --thinlto-cache-dir: the directory that caches the native objects.
  FileCache cache;
  StringRef cacheDir = toRef(cfg.thinLTOCacheDir);
  if (!cacheDir.empty())
    cache = check(localCache("ThinLTO", "Thin", cacheDir,
                             createAddBufferFn(files, filenames),
                             cfg.dtltoDistributor.size != 0));

  if (added) {
    // --lto-emit-llvm relies on PreCodeGenModuleHook, which is skipped on a
    // partition cache hit.
    bool cacheLTOPartitions = cfg.ltoPartitionsUseThinLTOCache && !cfg.emitLLVM;
    checkError(ltoObj->run(
        [&](size_t task, const Twine &moduleName) {
          buf[task].first = moduleName.str();
          return std::make_unique<CachedFileStream>(
              std::make_unique<raw_svector_ostream>(buf[task].second));
        },
        cache, cacheLTOPartitions));
  }

  // Emit empty index files for non-indexed files but not in single-module mode.
  if (!cfg.thinLTOModulesToCompile.size) {
    for (StringRef s : thinIndices) {
      std::string path = getThinLTOOutputFile(cfg, s);
      openFile(path + ".thinlto.bc");
      if (cfg.thinLTOEmitImportsFiles)
        openFile(path + ".imports");
    }
  }

  if (cfg.thinLTOEmitIndexFiles)
    thinLTOCreateEmptyIndexFiles(cfg, lazyInputs);

  StringRef ltoObjPath = toRef(cfg.ltoObjPath);
  if (cfg.thinLTOIndexOnly) {
    if (!ltoObjPath.empty())
      saveBuffer(buf[0].second, ltoObjPath);

    // Only the index files: the backends run elsewhere.
    if (indexFile)
      indexFile->close();
    return 0;
  }

  if (!cacheDir.empty()) {
    // readConfigs has checked the policy (checkCachePolicy).
    CachePruningPolicy policy =
        check(parseCachePruningPolicy(toRef(cfg.thinLTOCachePolicy)));
    check(pruneCache(cacheDir, policy, files));
  }

  bool savePrelink = is_contained(toRefs(cfg.saveTempsArgs), "prelink");
  const char *ext = cfg.ltoEmitAsm ? ".s" : ".o";
  StringRef outputFile = toRef(cfg.outputFile);
  for (unsigned i = 0; i != maxTasks; ++i) {
    StringRef bitcodeFilePath;
    StringRef objBuf;
    if (files[i]) {
      // An object from the cache or a DTLTO backend; filenames[i] is the
      // bitcode file's identifier.
      objBuf = files[i]->getBuffer();
      bitcodeFilePath = filenames[i];
    } else {
      // Get the native relocatable file after in-process LTO compilation.
      objBuf = buf[i].second;
      bitcodeFilePath = buf[i].first;
    }
    if (!ltoObjPath.empty())
      saveBuffer(objBuf, ltoObjPath + (i == 0 ? "" : Twine(i)));
    if (objBuf.empty())
      continue;

    // path/to/x.o with -o a.out gives path/to/a.out.lto.x.o.
    std::string ltoObjName;
    if (bitcodeFilePath == "ld-temp.o") {
      ltoObjName = (Twine(outputFile) + ".lto" +
                    (i == 0 ? Twine("") : Twine('.') + Twine(i)) + ext)
                       .str();
    } else {
      StringRef directory = sys::path::parent_path(bitcodeFilePath);
      // An archive member ("d/a.a(coll.o at 8)") gives its file name, a file
      // its stem (d/a.o => a).
      StringRef baseName = bitcodeFilePath.ends_with(")")
                               ? sys::path::filename(bitcodeFilePath)
                               : sys::path::stem(bitcodeFilePath);
      StringRef outputFileBaseName = sys::path::filename(outputFile);
      SmallString<256> path;
      sys::path::append(path, directory,
                        outputFileBaseName + ".lto." + baseName + ext);
      sys::path::remove_dots(path, true);
      ltoObjName = std::string(path);
    }
    if (savePrelink || cfg.ltoEmitAsm)
      saveBuffer(objBuf, ltoObjName);
    if (!cfg.ltoEmitAsm)
      objects.push_back({save(ltoObjName), toStr(objBuf)});
  }
  *out = objects.data();
  return objects.size();
}

namespace {
LtoCompiler *createCompiler(const LtoConfig *cfg) {
  return new LtoCompiler(*cfg);
}

void setBitcodeLibFuncs(LtoCompiler *c, LtoStrList names) {
  c->ltoObj->setBitcodeLibFuncs(toRefs(names));
}

void add(LtoCompiler *c, LtoInput *in, const uint8_t *res, size_t n) {
  lto::InputFile &obj = *in->obj;
  if (c->cfg.thinLTOEmitIndexFiles)
    c->thinIndices.insert(obj.getName());
  std::vector<lto::SymbolResolution> resols(n);
  for (size_t i = 0; i != n; ++i) {
    lto::SymbolResolution &r = resols[i];
    r.Prevailing = (res[i] & LtoResPrevailing) != 0;
    r.FinalDefinitionInLinkageUnit =
        (res[i] & LtoResFinalDefinitionInLinkageUnit) != 0;
    r.VisibleToRegularObj = (res[i] & LtoResVisibleToRegularObj) != 0;
    r.ExportDynamic = (res[i] & LtoResExportDynamic) != 0;
    r.LinkerRedefined = (res[i] & LtoResLinkerRedefined) != 0;
  }
  c->added = true;
  checkError(c->ltoObj->add(std::move(in->obj), resols));
}

size_t compile(LtoCompiler *c, LtoInput *const *lazyInputs, size_t n,
               const LtoObject **out) {
  return c->compile(ArrayRef(lazyInputs, n), out);
}

void waitForCleanup(LtoCompiler *c) { c->ltoObj->waitForCleanup(); }

void shutdown() { llvm_shutdown(); }

size_t getTimeTraceEvents(const LtoTimeTraceEvent **out) {
  static std::vector<LtoTimeTraceEvent> events;
  if (!timeTraceProfilerEnabled())
    return 0;
  SmallString<0> buf;
  raw_svector_ostream os(buf);
  timeTraceProfilerWrite(os);
  timeTraceProfilerCleanup();
  Expected<json::Value> v = json::parse(buf);
  if (!v) {
    consumeError(v.takeError());
    return 0;
  }
  json::Array *traceEvents = v->getAsObject()->getArray("traceEvents");
  int64_t anchorTs = 0;
  for (const json::Value &e : *traceEvents)
    if (e.getAsObject()->getString("name") == anchorName)
      anchorTs = std::max(anchorTs, *e.getAsObject()->getInteger("ts"));
  for (const json::Value &e : *traceEvents) {
    const json::Object &o = *e.getAsObject();
    StringRef name = o.getString("name").value_or("");
    const json::Object *args = o.getObject("args");
    // The complete events, without LLVM's totals.
    if (o.getString("ph") != "X" || name == anchorName ||
        (name.starts_with("Total ") && args && args->get("count")))
      continue;
    uint64_t start = anchorUs - anchorTs + *o.getInteger("ts");
    LtoTimeTraceEvent r;
    r.tid = *o.getInteger("tid");
    r.start = start * 1000;
    r.end = (start + *o.getInteger("dur")) * 1000;
    r.name = save(name);
    r.detail = save(args ? args->getString("detail").value_or("") : "");
    r.topmost = true;
    events.push_back(r);
  }
  // An event nested in one of the same name on its thread is not topmost.
  std::vector<LtoTimeTraceEvent *> order;
  for (LtoTimeTraceEvent &e : events)
    order.push_back(&e);
  llvm::stable_sort(order, [](LtoTimeTraceEvent *a, LtoTimeTraceEvent *b) {
    return std::tie(a->tid, a->start, b->end) <
           std::tie(b->tid, b->start, a->end);
  });
  DenseMap<std::pair<uint64_t, StringRef>, uint64_t> maxEnd;
  for (LtoTimeTraceEvent *e : order) {
    uint64_t &m = maxEnd[{e->tid, toRef(e->name)}];
    if (m >= e->end)
      e->topmost = false;
    m = std::max(m, e->end);
  }
  *out = events.data();
  return events.size();
}

const LtoPluginApi api = {
    LLD_ELF_LTO_PLUGIN_VERSION,
    init,
    parseOption,
    createInput,
    checkCachePolicy,
    getRuntimeLibcallSymbols,
    getLibFuncSymbols,
    createCompiler,
    setBitcodeLibFuncs,
    add,
    compile,
    waitForCleanup,
    shutdown,
    getTimeTraceEvents,
};
} // namespace

extern "C" __attribute__((visibility("default"))) const LtoPluginApi *
auldLtoPluginGetApi(uint32_t version) {
  return version == LLD_ELF_LTO_PLUGIN_VERSION ? &api : nullptr;
}
