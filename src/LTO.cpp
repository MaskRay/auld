//===- LTO.cpp - port of lld/ELF/LTO.cpp and BitcodeFile ------------------===//

// The linker's half of LTO: loading auld-lto.so, bitcode files and their
// symbol resolution; what calls LLVM is in lto/Plugin.cpp.
#include "LTO.h"
#include "InputFiles.h"
#include "LTOPlugin.h"
#include "Support/TimeProfiler.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include <mutex>
#ifndef _WIN32
#include <dlfcn.h>
#include <unistd.h>
#endif

using namespace llvm::ELF;
using namespace lld;
using namespace lld::elf;

static StringRef ltoRef(LtoStr s) { return {s.data, s.size}; }
static LtoStr ltoStr(StringRef s) { return {s.data(), s.size()}; }
static SmallVector<StringRef, 0> ltoRefs(LtoStrList l) {
  SmallVector<StringRef, 0> v;
  for (size_t i = 0; i != l.size; ++i)
    v.push_back(ltoRef(l.data[i]));
  return v;
}
template <class Range> static LtoStrList ltoList(const Range &v) {
  LtoStr *p = allocN<LtoStr>(v.size());
  size_t i = 0;
  for (StringRef s : v)
    p[i++] = ltoStr(s);
  return {p, i};
}

//===--- Loading the plugin ---===//

static std::once_flag pluginOnce;
static const LtoPluginApi *pluginApi;
// Why loadLtoPlugin failed.
static const char *pluginError;
static LtoHost pluginHost;

static void hostDiag(void *p, LtoDiagKind kind, LtoStr msg) {
  Ctx &ctx = *static_cast<Ctx *>(p);
  StringRef m = ltoRef(msg);
  switch (kind) {
  case LtoDiagError:
    ctx.e.error(m);
    break;
  case LtoDiagWarning:
    ctx.e.warn(m);
    break;
  case LtoDiagMessage:
    ctx.e.message(m);
    break;
  case LtoDiagFatal:
    ctx.e.fatal(m);
  }
}

static void hostMarkBuffersAsDontNeed(void *p) {
  markBuffersAsDontNeed(*static_cast<Ctx *>(p));
}

#ifndef _WIN32
// $LLD_LTO_PLUGIN, else auld-lto.so beside the executable; empty if the
// executable's directory is unknown.
static std::string getPluginPath() {
  if (const char *p = getenv("LLD_LTO_PLUGIN"); p && *p)
    return p;
  char buf[4096];
  ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf));
  if (n <= 0 || size_t(n) == sizeof(buf))
    return "";
  std::string dir(path::parent_path(StringRef(buf, n)));
  path::append(dir, "auld-lto.so");
  return dir;
}
#endif

// The plugin, or null if it cannot be loaded. Thread-safe.
static const LtoPluginApi *loadLtoPlugin(Ctx &ctx) {
#ifndef _WIN32
  std::call_once(pluginOnce, [&] {
    std::string path = getPluginPath();
    if (path.empty()) {
      pluginError = "the executable's directory is unknown; set LLD_LTO_PLUGIN";
      return;
    }
    void *h = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!h) {
      pluginError = ctx.saver.save(dlerror()).data();
      return;
    }
    auto getApi =
        reinterpret_cast<LtoPluginGetApiFn>(dlsym(h, LLD_ELF_LTO_PLUGIN_ENTRY));
    const LtoPluginApi *api =
        getApi ? getApi(LLD_ELF_LTO_PLUGIN_VERSION) : nullptr;
    if (!api) {
      pluginError =
          ctx.saver
              .save(path + ": not an LTO plugin of interface version " +
                    std::to_string(LLD_ELF_LTO_PLUGIN_VERSION))
              .data();
      return;
    }
    pluginHost = {&ctx, hostDiag, hostMarkBuffersAsDontNeed};
    api->init(&pluginHost);
    pluginApi = api;
    exitHook.store(api->shutdown, std::memory_order_release);
  });
#endif
  return pluginApi;
}

// The plugin; a Fatal if it cannot be loaded.
static const LtoPluginApi &getLtoPlugin(Ctx &ctx) {
#ifdef _WIN32
  Fatal(ctx) << "LTO on Windows is not supported yet";
#endif
  const LtoPluginApi *api = loadLtoPlugin(ctx);
  if (!api)
    Fatal(ctx) << "cannot load the LTO plugin: " << pluginError;
  return *api;
}

void elf::checkThinLTOCachePolicy(Ctx &ctx) {
  LtoStr err;
  if (!getLtoPlugin(ctx).checkCachePolicy(ltoStr(ctx.arg.thinLTOCachePolicy),
                                          &err))
    Fatal(ctx) << "--thinlto-cache-policy: invalid cache policy: "
               << ltoRef(err);
}

void elf::parseClangOptions(Ctx &ctx) {
  auto &opts = ctx.arg.clangOptions;
  if (ctx.arg.numClangOptionsParsed == opts.size())
    return;
  const LtoPluginApi &api = getLtoPlugin(ctx);
  for (size_t &i = ctx.arg.numClangOptionsParsed; i != opts.size(); ++i) {
    LtoStr err;
    if (!api.parseOption(ltoStr(ctx.arg.progName), ltoStr(opts[i].first), &err))
      ErrAlways(ctx) << opts[i].second << ": " << ltoRef(err);
  }
}

//===--- BitcodeFile ---===//

// IRObjectFile::findBitcodeInMemBuffer for an ELF relocatable object.
StringRef elf::findFatLTOBitcode(ObjFile &f) {
  ArrayRef<Elf_Shdr> shdrs = f.getELFShdrs();
  if (shdrs.empty())
    return {};
  uint32_t index = f.getHeader().e_shstrndx;
  if (index == SHN_XINDEX)
    index = shdrs[0].sh_link;
  if (index == 0 || index >= shdrs.size() || !f.inFile(shdrs[index]))
    return {};
  StringRef shstrtab(reinterpret_cast<const char *>(f.data(shdrs[index])),
                     shdrs[index].sh_size);
  for (const Elf_Shdr &sec : shdrs) {
    if (sec.sh_name >= shstrtab.size() ||
        StringRef(shstrtab.data() + sec.sh_name)
                .take_front(shstrtab.size() - sec.sh_name) != ".llvm.lto")
      continue;
    if (sec.sh_type == SHT_NOBITS || sec.sh_size <= 1 || !f.inFile(sec))
      return {};
    return {reinterpret_cast<const char *>(f.data(sec)), size_t(sec.sh_size)};
  }
  return {};
}

void BitcodeFile::load(bool fatLTOObject, uint64_t offsetInArchive) {
  const LtoPluginApi *api = loadLtoPlugin(ctx);
  // parse reports it.
  if (!api)
    return;

  std::string path = mb.getBufferIdentifier().str();
  if (ctx.arg.thinLTOIndexOnly) {
    StringRef p = mb.getBufferIdentifier();
    auto [suffix, repl] = ctx.arg.thinLTOObjectSuffixReplace;
    if (p.consume_back(suffix))
      path = (p + repl);
  }

  // ThinLTO needs unique module names: two archives may have members of the
  // same name, so a member's name carries its offset.
  StringRef name =
      archiveName.empty()
          ? ctx.saver.save(path)
          : ctx.saver.save(archiveName + "(" + path::filename(path) + " at " +
                           std::to_string(offsetInArchive) + ")");

  info = make<LtoInputInfo>();
  LtoStr err;
  obj = api->createInput(ltoStr(mb.getBuffer()), ltoStr(name),
                         ltoStr(archiveName), ltoStr(mb.getBufferIdentifier()),
                         fatLTOObject, info, &err);
  if (!obj)
    Fatal(ctx) << this << ": " << ltoRef(err);

  ekind = info->is64 ? (info->isLE ? ELF64LEKind : ELF64BEKind)
                     : (info->isLE ? ELF32LEKind : ELF32BEKind);
  emachine = info->emachine;
  if (emachine == EM_NONE)
    ErrAlways(ctx) << mb.getBufferIdentifier()
                   << ": could not infer e_machine from bitcode target triple "
                   << ltoRef(info->triple);
  osabi = info->osabi;

  numSymbols = info->numSymbols;
  globals = allocN<Symbol *>(numSymbols);
  std::fill_n(globals, numSymbols, nullptr);
}

static void createBitcodeSymbol(Ctx &ctx, Symbol *&sym, const LtoSymbol &objSym,
                                BitcodeFile &f) {
  uint8_t binding = (objSym.flags & LtoSymWeak) ? STB_WEAK : STB_GLOBAL;
  uint8_t type = (objSym.flags & LtoSymTLS) ? STT_TLS : STT_NOTYPE;
  uint8_t visibility = objSym.visibility;

  if (!sym)
    sym = ctx.symtab->insert(ltoRef(objSym.name));

  if (objSym.flags & LtoSymUndefined) {
    sym->resolve(ctx, Undefined{&f, binding, visibility, type});
    sym->referenced = true;
    return;
  }

  if (objSym.flags & LtoSymCommon) {
    sym->resolve(ctx, CommonSymbol{&f, binding, visibility, STT_OBJECT,
                                   objSym.commonAlign, objSym.commonSize});
  } else {
    Defined newSym(&f, binding, visibility, type, 0, 0, nullptr);
    // Omittable if every bitcode definition is and, as
    // parseVersionAndComputeIsPreemptible tests, !isUsedInRegularObj.
    sym->ltoCanOmit = (objSym.flags & LtoSymCanOmit) &&
                      (!sym->isDefined() || sym->ltoCanOmit);
    sym->resolve(ctx, newSym);
  }
}

void BitcodeFile::parse() {
  if (!obj)
    getLtoPlugin(ctx);
  for (size_t i = 0; i != info->numComdats; ++i) {
    const LtoComdat &c = info->comdats[i];
    bool kept = c.noDeduplicate;
    if (!kept) {
      // The signature shares the symbol of that name, as for ELF groups.
      StringRef name = ctx.saver.save(ltoRef(c.name));
      Symbol *sig = ctx.symtab->intern(name, xxh3_64bits(name));
      kept = !sig->comdatTaken;
      sig->comdatTaken = true;
    }
    keptComdats.push_back(kept);
  }

  // Process defined symbols first. See the comment in
  // ObjFile<ELFT>::initializeSymbols.
  for (size_t i = 0; i != info->numSymbols; ++i)
    if (!(info->symbols[i].flags & LtoSymUndefined))
      createBitcodeSymbol(ctx, globals[i], info->symbols[i], *this);
  for (size_t i = 0; i != info->numSymbols; ++i)
    if (info->symbols[i].flags & LtoSymUndefined)
      createBitcodeSymbol(ctx, globals[i], info->symbols[i], *this);

  for (size_t i = 0; i != info->numDependentLibraries; ++i)
    addDependentLibrary(ctx, ltoRef(info->dependentLibraries[i]), this);
}

void BitcodeFile::parseLazy() {
  if (!obj)
    getLtoPlugin(ctx);
  for (size_t i = 0; i != numSymbols; ++i) {
    const LtoSymbol &irSym = info->symbols[i];
    if (!(irSym.flags & LtoSymUndefined)) {
      Symbol *sym = ctx.symtab->insert(ltoRef(irSym.name));
      sym->resolve(ctx, LazySymbol{*this});
      globals[i] = sym;
    }
  }
}

void BitcodeFile::postParse() {
  for (size_t i = 0; i != info->numSymbols; ++i) {
    const LtoSymbol &irSym = info->symbols[i];
    const Symbol &sym = *globals[i];
    if (sym.file == this || !sym.isDefined() ||
        (irSym.flags & (LtoSymUndefined | LtoSymCommon | LtoSymWeak)))
      continue;
    int c = irSym.comdatIndex;
    if (c != -1 && !keptComdats[c])
      continue;
    reportDuplicate(ctx, sym, this, nullptr, 0);
  }
}

const InputFile *elf::findComdatOwner(Ctx &ctx, StringRef signature) {
  for (BitcodeFile *f : ctx.bitcodeFiles)
    for (size_t i = 0; i != f->keptComdats.size(); ++i)
      if (f->keptComdats[i] && !f->info->comdats[i].noDeduplicate &&
          ltoRef(f->info->comdats[i].name) == signature)
        return f;
  return nullptr;
}

SmallVector<StringRef, 0> elf::getRuntimeLibcallSymbols(Ctx &ctx) {
  return ltoRefs(getLtoPlugin(ctx).getRuntimeLibcallSymbols(
      ctx.bitcodeFiles.front()->info->triple));
}

SmallVector<StringRef, 0> elf::getLibFuncSymbols(Ctx &ctx) {
  return ltoRefs(getLtoPlugin(ctx).getLibFuncSymbols(
      ctx.bitcodeFiles.front()->info->triple));
}

// lld's madvise of the input buffers is left out (a heap copy would read as
// zeros); its time trace event is kept.
void elf::markBuffersAsDontNeed(Ctx &ctx) {
  TimeTraceScope timeScope("Mark buffers as dontneed");
}

void elf::importLtoTimeTrace(Ctx &ctx) {
  const LtoTimeTraceEvent *events;
  size_t n = getLtoPlugin(ctx).getTimeTraceEvents(&events);
  for (size_t i = 0; i != n; ++i) {
    const LtoTimeTraceEvent &e = events[i];
    timeTraceProfilerAddEvent(e.tid, e.start, e.end, ltoRef(e.name),
                              ltoRef(e.detail), e.topmost);
  }
}

//===--- BitcodeCompiler ---===//

static LtoConfig *createConfig(Ctx &ctx) {
  Config &a = ctx.arg;
  auto *c = make<LtoConfig>();
  c->outputFile = ltoStr(a.outputFile);
  c->dwoDir = ltoStr(a.dwoDir);
  c->ltoAAPipeline = ltoStr(a.ltoAAPipeline);
  c->ltoBasicBlockSections = ltoStr(a.ltoBasicBlockSections);
  c->ltoCSProfileFile = ltoStr(a.ltoCSProfileFile);
  c->ltoNewPmPasses = ltoStr(a.ltoNewPmPasses);
  c->ltoObjPath = ltoStr(a.ltoObjPath);
  c->ltoSampleProfile = ltoStr(a.ltoSampleProfile);
  c->optRemarksFilename = ltoStr(a.optRemarksFilename);
  c->optRemarksPasses = ltoStr(a.optRemarksPasses);
  c->optRemarksFormat = ltoStr(a.optRemarksFormat);
  c->optStatsFilename = ltoStr(a.optStatsFilename);
  c->thinLTOCacheDir = ltoStr(a.thinLTOCacheDir);
  c->thinLTOCachePolicy = ltoStr(a.thinLTOCachePolicy);
  c->thinLTOIndexOnlyArg = ltoStr(a.thinLTOIndexOnlyArg);
  c->thinLTOJobs = ltoStr(a.thinLTOJobs);
  c->thinLTOObjectSuffixReplaceOld = ltoStr(a.thinLTOObjectSuffixReplace.first);
  c->thinLTOObjectSuffixReplaceNew =
      ltoStr(a.thinLTOObjectSuffixReplace.second);
  c->thinLTOPrefixReplaceOld = ltoStr(a.thinLTOPrefixReplaceOld);
  c->thinLTOPrefixReplaceNew = ltoStr(a.thinLTOPrefixReplaceNew);
  c->thinLTOPrefixReplaceNativeObject =
      ltoStr(a.thinLTOPrefixReplaceNativeObject);
  c->dtltoDistributor = ltoStr(a.dtltoDistributor);
  c->dtltoCompiler = ltoStr(a.dtltoCompiler);
  c->mllvmOpts = ltoList(a.mllvmOpts);
  c->passPlugins = ltoList(a.passPlugins);
  c->passPluginArgs = ltoList(a.passPluginArgs);
  c->thinLTOModulesToCompile = ltoList(a.thinLTOModulesToCompile);
  c->dtltoDistributorArgs = ltoList(a.dtltoDistributorArgs);
  c->dtltoCompilerPrependArgs = ltoList(a.dtltoCompilerPrependArgs);
  c->dtltoCompilerArgs = ltoList(a.dtltoCompilerArgs);
  c->saveTempsArgs = ltoList(a.saveTempsArgs);
  c->hasOptRemarksHotnessThreshold = a.optRemarksHotnessThreshold.has_value();
  c->optRemarksHotnessThreshold = a.optRemarksHotnessThreshold.value_or(0);
  c->ltoo = a.ltoo;
  c->ltoCgo = a.ltoCgo;
  c->ltoPartitions = a.ltoPartitions;
  c->ltoKind = a.ltoKind;
  c->disableVerify = a.disableVerify;
  c->emitLLVM = a.emitLLVM;
  c->isPic = a.isPic;
  c->relocatable = a.relocatable;
  c->ltoBBAddrMap = a.ltoBBAddrMap;
  c->ltoCSProfileGenerate = a.ltoCSProfileGenerate;
  c->ltoDebugPassManager = a.ltoDebugPassManager;
  c->ltoEmitAsm = a.ltoEmitAsm;
  c->ltoPartitionsUseThinLTOCache = a.ltoPartitionsUseThinLTOCache;
  c->ltoPGOWarnMismatch = a.ltoPGOWarnMismatch;
  c->ltoUniqueBasicBlockSectionNames = a.ltoUniqueBasicBlockSectionNames;
  c->ltoValidateAllVtablesHaveTypeInfos = a.ltoValidateAllVtablesHaveTypeInfos;
  c->ltoWholeProgramVisibility = a.ltoWholeProgramVisibility;
  c->ltoAllVtablesHaveTypeInfos = ctx.ltoAllVtablesHaveTypeInfos;
  c->optRemarksWithHotness = a.optRemarksWithHotness;
  c->thinLTOEmitImportsFiles = a.thinLTOEmitImportsFiles;
  c->thinLTOEmitIndexFiles = a.thinLTOEmitIndexFiles;
  c->thinLTOIndexOnly = a.thinLTOIndexOnly;
  c->timeTraceEnabled = a.timeTraceEnabled;
  return c;
}

BitcodeCompiler::BitcodeCompiler(Ctx &ctx) : ctx(ctx), api(getLtoPlugin(ctx)) {
  // --plugin-opt=mcpu= alone has not loaded the plugin in readConfigs.
  parseClangOptions(ctx);
  compiler = api.createCompiler(createConfig(ctx));

  // Initialize usedStartStop.
  if (ctx.bitcodeFiles.empty())
    return;
  for (Symbol *sym : ctx.symtab->getSymbols()) {
    if (sym->isPlaceholder())
      continue;
    StringRef s = sym->getName();
    for (StringRef prefix : {"__start_", "__stop_"})
      if (s.starts_with(prefix))
        usedStartStop.insert(s.substr(prefix.size()));
  }
}

void BitcodeCompiler::waitForLTOCleanup() { api.waitForCleanup(compiler); }

void BitcodeCompiler::add(BitcodeFile &f) {
  bool isExec = !ctx.arg.shared && !ctx.arg.relocatable;
  ArrayRef<Symbol *> syms = f.getSymbols();
  const LtoSymbol *objSyms = f.info->symbols;
  SmallVector<uint8_t, 0> resols(syms.size());

  // Provide a resolution to the LTO API for each symbol.
  for (size_t i = 0, e = syms.size(); i != e; ++i) {
    Symbol *sym = syms[i];
    const LtoSymbol &objSym = objSyms[i];
    uint8_t &r = resols[i];

    // IRObjectFile reports a symbol defined in module asm twice: the
    // undefined copy must not prevail.
    bool prevailing = !(objSym.flags & LtoSymUndefined) && sym->file == &f;
    if (prevailing)
      r |= LtoResPrevailing;

    // Preserved: everything with -r, symbols of regular objects, of --wrap, of
    // dynamic linking, and C-named sections with __start_/__stop_ symbols.
    if (ctx.arg.relocatable || sym->isUsedInRegularObj ||
        sym->referencedAfterWrap || (prevailing && sym->isExported) ||
        usedStartStop.contains(ltoRef(objSym.sectionName)))
      r |= LtoResVisibleToRegularObj;
    // Identify symbols exported dynamically, and that therefore could be
    // referenced by a shared library not visible to the linker.
    if (sym->computeBinding(ctx) != STB_LOCAL &&
        (ctx.arg.exportDynamic || sym->isExported))
      r |= LtoResExportDynamic;
    if ((isExec || sym->visibility() != STV_DEFAULT) && sym->isDefined() &&
        // Not an absolute symbol of an ELF file or a script (PC-relative
        // references to it would fail); a bitcode symbol has no section.
        !(sym->section == nullptr &&
          (sym->file->isInternal() || sym->file->isElf())))
      r |= LtoResFinalDefinitionInLinkageUnit;

    if (prevailing)
      Undefined(ctx.internalFile, STB_GLOBAL, STV_DEFAULT, sym->type)
          .overwrite(*sym);

    // No interprocedural optimization of --wrap symbols: their values are not
    // final yet.
    if (sym->scriptDefined)
      r |= LtoResLinkerRedefined;
  }
  api.add(compiler, f.obj, resols.data(), resols.size());
  f.obj = nullptr;
}

void BitcodeCompiler::setBitcodeLibFuncs(ArrayRef<StringRef> bitcodeLibFuncs) {
  api.setBitcodeLibFuncs(compiler, ltoList(bitcodeLibFuncs));
}

// Merge all the bitcode files we have seen, codegen the result
// and return the resulting ObjectFile(s).
SmallVector<ObjFile *, 0> BitcodeCompiler::compile() {
  // The lazy bitcode files that were not added, for the empty index files.
  SmallVector<LtoInput *, 0> lazy;
  if (ctx.arg.thinLTOEmitIndexFiles) {
    DenseSet<StringRef> linkedBitCodeFiles;
    for (BitcodeFile *f : ctx.bitcodeFiles)
      linkedBitCodeFiles.insert(f->getName());
    for (BitcodeFile *f : ctx.lazyBitcodeFiles)
      if (f->lazy && f->obj && !linkedBitCodeFiles.contains(f->getName()))
        lazy.push_back(f->obj);
  }

  const LtoObject *objects;
  size_t n = api.compile(compiler, lazy.data(), lazy.size(), &objects);
  SmallVector<ObjFile *, 0> ret;
  for (size_t i = 0; i != n; ++i) {
    MemoryBufferRef mb(ltoRef(objects[i].data),
                       ctx.saver.save(ltoRef(objects[i].name)));
    auto *f = make<ObjFile>(ctx, mb);
    if (f->readKind()) {
      f->init();
      f->internSymbols();
    }
    ret.push_back(f);
  }
  return ret;
}
