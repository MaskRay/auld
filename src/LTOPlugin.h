/*===- LTOPlugin.h - the C interface of auld-lto.so -------------*- C -*-===*/

/* The whole interface between auld and auld-lto.so, the only code that links
   LLVM: C types only. All memory either side hands over stays valid until
   exit, LtoInputs and their LtoInputInfo arrays included, except the *err of
   parseOption and createInput (until that function's next call). */
#ifndef LLD_ELF_LTO_PLUGIN_H
#define LLD_ELF_LTO_PLUGIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bumped on every change of a struct or function below. */
#define LLD_ELF_LTO_PLUGIN_VERSION 1
/* The one symbol the plugin exports: LtoPluginGetApiFn. */
#define LLD_ELF_LTO_PLUGIN_ENTRY "auldLtoPluginGetApi"

typedef struct LtoStr {
  const char *data;
  size_t size;
} LtoStr;

typedef enum LtoDiagKind {
  LtoDiagError,   /* lld's error() */
  LtoDiagWarning, /* lld's warn() */
  LtoDiagMessage, /* lld's message() */
  LtoDiagFatal    /* lld's fatal(): the host does not return */
} LtoDiagKind;

/* What auld provides. Every callback may be called from any thread. */
typedef struct LtoHost {
  void *ctx;
  void (*diag)(void *ctx, LtoDiagKind kind, LtoStr msg);
  /* lld's markBuffersAsDontNeed(ctx, true), after regular LTO's link. */
  void (*markBuffersAsDontNeed)(void *ctx);
} LtoHost;

/* lto::InputFile::Symbol, flattened. */
enum {
  LtoSymUndefined = 1 << 0,
  LtoSymWeak = 1 << 1,
  LtoSymCommon = 1 << 2,
  LtoSymTLS = 1 << 3,
  LtoSymCanOmit = 1 << 4 /* canBeOmittedFromSymbolTable() */
};

typedef struct LtoSymbol {
  LtoStr name;
  LtoStr sectionName;
  uint64_t commonSize;
  uint32_t commonAlign;
  int32_t comdatIndex; /* -1 if none */
  uint8_t flags;       /* LtoSym* */
  uint8_t visibility;  /* STV_* */
} LtoSymbol;

typedef struct LtoComdat {
  LtoStr name;
  bool noDeduplicate; /* Comdat::NoDeduplicate */
} LtoComdat;

/* A bitcode input: lld's BitcodeFile::obj. */
typedef struct LtoInput LtoInput;

typedef struct LtoInputInfo {
  LtoStr triple;
  uint16_t emachine; /* EM_NONE if the triple names no ELF machine */
  uint8_t osabi;
  bool is64;
  bool isLE;
  const LtoSymbol *symbols;
  size_t numSymbols;
  const LtoComdat *comdats;
  size_t numComdats;
  const LtoStr *dependentLibraries;
  size_t numDependentLibraries;
} LtoInputInfo;

/* lto::SymbolResolution, one byte per symbol. */
enum {
  LtoResPrevailing = 1 << 0,
  LtoResFinalDefinitionInLinkageUnit = 1 << 1,
  LtoResVisibleToRegularObj = 1 << 2,
  LtoResExportDynamic = 1 << 3,
  LtoResLinkerRedefined = 1 << 4
};

/* lld's LtoKind, from --lto=. */
typedef enum LtoKind {
  LtoKindUnifiedThin,
  LtoKindUnifiedRegular,
  LtoKindDefault
} LtoKind;

typedef struct LtoStrList {
  const LtoStr *data;
  size_t size;
} LtoStrList;

/* The options of lld's createConfig and BitcodeCompiler, by lld's names. */
typedef struct LtoConfig {
  LtoStr outputFile;
  LtoStr dwoDir;
  LtoStr ltoAAPipeline;
  LtoStr ltoBasicBlockSections;
  LtoStr ltoCSProfileFile;
  LtoStr ltoNewPmPasses;
  LtoStr ltoObjPath;
  LtoStr ltoSampleProfile;
  LtoStr optRemarksFilename;
  LtoStr optRemarksPasses;
  LtoStr optRemarksFormat;
  LtoStr optStatsFilename;
  LtoStr thinLTOCacheDir;
  LtoStr thinLTOCachePolicy;
  LtoStr thinLTOIndexOnlyArg;
  LtoStr thinLTOJobs;
  LtoStr thinLTOObjectSuffixReplaceOld;
  LtoStr thinLTOObjectSuffixReplaceNew;
  LtoStr thinLTOPrefixReplaceOld;
  LtoStr thinLTOPrefixReplaceNew;
  LtoStr thinLTOPrefixReplaceNativeObject;
  LtoStr dtltoDistributor;
  LtoStr dtltoCompiler;
  LtoStrList mllvmOpts;
  LtoStrList passPlugins;
  LtoStrList passPluginArgs;
  LtoStrList thinLTOModulesToCompile;
  LtoStrList dtltoDistributorArgs;
  LtoStrList dtltoCompilerPrependArgs;
  LtoStrList dtltoCompilerArgs;
  LtoStrList saveTempsArgs;
  uint64_t optRemarksHotnessThreshold;
  unsigned ltoo;
  unsigned ltoCgo;
  unsigned ltoPartitions;
  uint8_t ltoKind; /* LtoKind */
  bool hasOptRemarksHotnessThreshold;
  bool disableVerify;
  bool emitLLVM;
  bool isPic;
  bool relocatable;
  bool ltoBBAddrMap;
  bool ltoCSProfileGenerate;
  bool ltoDebugPassManager;
  bool ltoEmitAsm;
  bool ltoPartitionsUseThinLTOCache;
  bool ltoPGOWarnMismatch;
  bool ltoUniqueBasicBlockSectionNames;
  bool ltoValidateAllVtablesHaveTypeInfos;
  bool ltoWholeProgramVisibility;
  bool ltoAllVtablesHaveTypeInfos;
  bool optRemarksWithHotness;
  bool thinLTOEmitImportsFiles;
  bool thinLTOEmitIndexFiles;
  bool thinLTOIndexOnly;
  bool timeTraceEnabled;
} LtoConfig;

/* A native object that compile() returns: lld's ltoObjName and buffer. */
typedef struct LtoObject {
  LtoStr name;
  LtoStr data;
} LtoObject;

/* A completed --time-trace event of LLVM's profiler. */
typedef struct LtoTimeTraceEvent {
  uint64_t tid;
  uint64_t start; /* CLOCK_MONOTONIC nanoseconds */
  uint64_t end;
  LtoStr name;
  LtoStr detail;
  bool topmost; /* not nested in an event of the same name: in its total */
} LtoTimeTraceEvent;

/* lld's BitcodeCompiler. */
typedef struct LtoCompiler LtoCompiler;

typedef struct LtoPluginApi {
  uint32_t version; /* LLD_ELF_LTO_PLUGIN_VERSION */

  /* Once, before any other call. */
  void (*init)(const LtoHost *host);

  /* lld's parseClangOption: false and *err if LLVM's option parser rejects
     `opt`. Main thread. */
  bool (*parseOption)(LtoStr progName, LtoStr opt, LtoStr *err);

  /* lto::InputFile::create of `buffer` (kept by the input) as module `name`;
     null and *err on failure. Thread-safe; *err is per thread. */
  LtoInput *(*createInput)(LtoStr buffer, LtoStr name, LtoStr archivePath,
                           LtoStr memberName, bool fatLTOObject,
                           LtoInputInfo *info, LtoStr *err);

  /* llvm::parseCachePruningPolicy: false and *err if `policy` is invalid. */
  bool (*checkCachePolicy)(LtoStr policy, LtoStr *err);

  /* lto::LTO::getRuntimeLibcallSymbols and getLibFuncSymbols for a triple. */
  LtoStrList (*getRuntimeLibcallSymbols)(LtoStr triple);
  LtoStrList (*getLibFuncSymbols)(LtoStr triple);

  /* lld's BitcodeCompiler; `config` outlives it, add gives the input's module
     to LTO and compile gets the never-added lazy inputs (empty index files). */
  LtoCompiler *(*createCompiler)(const LtoConfig *config);
  void (*setBitcodeLibFuncs)(LtoCompiler *c, LtoStrList names);
  void (*add)(LtoCompiler *c, LtoInput *input, const uint8_t *resolutions,
              size_t numResolutions);
  size_t (*compile)(LtoCompiler *c, LtoInput *const *lazyInputs,
                    size_t numLazyInputs, const LtoObject **objects);
  void (*waitForCleanup)(LtoCompiler *c);
  /* llvm_shutdown, at exit: prints what -time-passes collected. */
  void (*shutdown)(void);
  /* With timeTraceEnabled, after waitForCleanup: LLVM's events. */
  size_t (*getTimeTraceEvents)(const LtoTimeTraceEvent **events);
} LtoPluginApi;

/* LLD_ELF_LTO_PLUGIN_ENTRY: null if the plugin does not speak `version`. */
typedef const LtoPluginApi *(*LtoPluginGetApiFn)(uint32_t version);

#ifdef __cplusplus
}
#endif

#endif
