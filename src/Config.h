//===- Config.h - port of lld/ELF/Config.h ----------------------*- C++ -*-===//
#ifndef LLD_ELF_CONFIG_H
#define LLD_ELF_CONFIG_H

#include "Compress.h"
#include "ELFTypes.h"
#include "ErrorHandler.h"
#include "Support/ADT.h"
#include "Support/Arena.h"
#include "Support/File.h"
#include "Support/Glob.h"
#include "Support/Parallel.h"
#include <atomic>
#include <tuple>

namespace lld::elf {
class TarWriter;
namespace opt {
class InputArgList;
}

struct ArchiveMember;
class InputFile;
class ELFFileBase;
class ObjFile;
class SharedFile;
class BinaryFile;
class BitcodeFile;
class BitcodeCompiler;
class InputSection;
class EhInputSection;
class OutputSection;
class SyntheticSection;
class Symbol;
class SymbolTable;
class LinkerScript;
class TargetInfo;
struct PhdrEntry;
struct SymbolAssignment;
struct Ctx;
struct BranchFixups;
struct SynthesizedRelocs;
class ARMExidxSyntheticSection;
class PPC64LongBranchTargetSection;
class BssSection;
class BuildIdSection;
class DebugNamesSection;
class DynSymbolTableSection;
class DynamicSection;
class GdbIndexSection;
class GnuHashTableSection;
class HashTableSection;
class IBTPltSection;
class PltSection;
class RelrSection;
class MemtagAndroidNote;
class MemtagGlobalDescriptors;
class VersionDefinitionSection;
class VersionNeedSection;
class VersionTableSection;
struct DynRelRun;
class EhFrameHeader;
class EhFrameSection;
class GnuPropertySection;
class GnuStackSection;
class GotPltSection;
class GotSection;
class IgotPltSection;
class IpltSection;
class RelocationSection;
class RelroPaddingSection;
class StringTableSection;
class SymbolTableSection;
class SymtabShndxSection;

enum ELFKind : uint8_t {
  ELFNoneKind,
  ELF32LEKind,
  ELF32BEKind,
  ELF64LEKind,
  ELF64BEKind
};
inline bool isBigEndian(ELFKind k) {
  return k == ELF32BEKind || k == ELF64BEKind;
}

// Calls f with the ELFType of kind k (lld's invokeELFT); ELF64LE is predicted.
template <class F> decltype(auto) invokeOnKind(ELFKind k, F &&f) {
  if (LLVM_LIKELY(k == ELF64LEKind))
    return f(ELF64LE());
  if (k == ELF32LEKind)
    return f(ELF32LE());
  if (k == ELF32BEKind)
    return f(ELF32BE());
  return f(ELF64BE());
}

// For -Bno-symbolic, -Bsymbolic-non-weak-functions, -Bsymbolic-functions,
// -Bsymbolic-non-weak, -Bsymbolic.
enum class BsymbolicKind { None, NonWeakFunctions, Functions, NonWeak, All };
// For --build-id.
enum class BuildIdKind { None, Fast, Md5, Sha1, Hexstring, Uuid };
// For --call-graph-profile-sort={none,hfsort,cdsort}.
enum class CGProfileSortKind { None, Hfsort, Cdsort };
// For --discard-{all,locals,none}.
enum class DiscardPolicy { Default, All, Locals, None };
// For --icf={none,safe,all}.
enum class ICFLevel { None, Safe, All };
// For --strip-{all,debug}.
enum class StripPolicy { None, All, Debug };
// For --unresolved-symbols.
enum class UnresolvedPolicy { ReportError, Warn, Ignore };
// For --orphan-handling.
enum class OrphanHandlingPolicy { Place, Warn, Error };
// For --sort-section and linkerscript sorting rules.
enum class SortSectionPolicy {
  Default,
  None,
  Alignment,
  Name,
  Priority,
  Reverse,
};
// For --target2
enum class Target2Policy { GotRel, Abs, Rel };
// For tracking ARM Float Argument PCS
enum class ARMVFPArgKind { Default, Base, VFP, ToolChain };
// For -z noseparate-code, -z separate-code and -z separate-loadable-segments.
enum class SeparateSegmentKind { None, Code, Loadable };
// For -z *stack
enum class GnuStackKind { None, Exec, NoExec };
// For -z gcs=
enum class GcsPolicy { Implicit, Never, Always };
// For -z zicfilp=
enum class ZicfilpPolicy { Implicit, Never, Unlabeled, FuncSig };
// For -z zicfiss=
enum class ZicfissPolicy { Implicit, Never, Always };
// For some options that resemble -z bti-report={none,warning,error}
enum class ReportPolicy { None, Warning, Error };

struct AArch64PauthAbiCoreInfo {
  uint64_t platform;
  uint64_t version;
  bool isValid() const { return platform || version; }
  static constexpr size_t size() { return sizeof(platform) + sizeof(version); }
  bool operator==(const AArch64PauthAbiCoreInfo &other) const {
    return platform == other.platform && version == other.version;
  }
  bool operator!=(const AArch64PauthAbiCoreInfo &other) const {
    return !(*this == other);
  }
};

struct SymbolVersion {
  StringRef name;
  bool isExternCpp;
  bool hasWildcard;
};

// This struct contains symbols version definition that
// can be found in version script if it is used for link.
struct VersionDefinition {
  StringRef name;
  uint16_t id;
  SmallVector<SymbolVersion, 0> nonLocalPatterns;
  SmallVector<SymbolVersion, 0> localPatterns;
};

// An input that createFiles has opened and identified; loadFiles turns the
// jobs into InputFiles in parallel.
struct LoadJob {
  // Other: an archive member that is neither ET_REL nor bitcode.
  enum Kind : uint8_t { Obj, Bitcode, Archive, Shared, Binary, Other };
  MemoryBufferRef mbref;
  StringRef path;
  Kind kind;
  bool inWholeArchive;
  bool lazy;
  bool asNeeded;
  bool withLOption;
  uint32_t groupId;
  // An archive: its members, the kind of file each gives, and the entry
  // count of its symbol table.
  ArrayRef<ArchiveMember> members;
  const Kind *memberKinds = nullptr;
  uint64_t numSymbols = 0;
  // The members of an archive could not be enumerated: a Fatal.
  bool unreadable = false;
};

class LinkerDriver {
public:
  LinkerDriver(Ctx &ctx) : ctx(ctx) {}
  LinkerDriver(LinkerDriver &) = delete;
  void linkerMain(ArrayRef<const char *> args);
  void addFile(StringRef path, bool withLOption);
  void addFile(ELFFileBase *ef);
  void addLibrary(StringRef name);

private:
  Ctx &ctx;
  void createFiles(opt::InputArgList &args);
  void preloadFiles(opt::InputArgList &args);
  void loadFiles();
  void createInputFiles(const LoadJob &job, SmallVectorImpl<InputFile *> &out);
  void parseFile(InputFile *file);
  void inferMachineType();
  void link(opt::InputArgList &args);

  // True if we are in --whole-archive and --no-whole-archive.
  bool inWholeArchive = false;
  // True if we are in --start-lib and --end-lib.
  bool inLib = false;
  // True if parseFile skipped an input of a target that auld does not link.
  bool skippedUnlinkable = false;
  // False during createFiles' option loop, where addFile queues jobs for one
  // parallel load; later files (dependent libraries) are loaded at once.
  bool filesLoaded = false;
  SmallVector<LoadJob, 0> loadJobs;
  // Files that dependent libraries added while the files were resolved.
  SmallVector<InputFile *, 0> lateFiles;
  // The number of leading files of ctx.objectFiles that loadFiles has run
  // initSectionsAndLocalSyms for.
  size_t numSectionsInitialized = 0;
  // --trace-symbol names.
  SmallVector<StringRef, 0> traceSymbols;
  // What symbol resolution, which runs while later files are still loaded,
  // reported: link() replays it where lld's parseFiles would print it.
  DeferredDiags resolveDiags;
  // What initSectionsAndLocalSyms (keyed by file) and postParse (keyed by
  // the number of files plus file) report.
  DeferredDiags sectionDiags;

public:
  SmallVector<InputFile *, 0> files;
  // See InputFile::groupId.
  uint32_t nextGroupId;
  bool isInGroup;
  SmallVector<std::pair<StringRef, unsigned>, 0> archiveFiles;
  // --in-implib: the Arm CMSE import library, which is not an input file.
  ObjFile *armCmseImpLib = nullptr;
};

// The global configuration. Most fields map directly to a command line
// option of the same name and are set by the driver.
struct Config {
  uint8_t osabi = 0;
  uint32_t andFeatures = 0;
  SetVector<std::string> dependencyFiles; // for --dependency-file
  StringMap<uint64_t> sectionStartMap;
  StringRef bfdname;
  StringRef chroot;
  StringRef dependencyFile;
  StringRef dynamicLinker;
  StringRef entry;
  StringRef emulation;
  StringRef fini;
  StringRef init;
  StringRef ltoObjPath;
  StringRef ltoSampleProfile;
  StringRef mapFile;
  StringRef outputFile;
  StringRef progName;
  StringRef printArchiveStats;
  StringRef printSymbolOrder;
  StringRef soName;
  StringRef sysroot;
  StringRef thinLTOIndexOnlyArg;
  StringRef whyExtract;
  SmallVector<GlobPattern, 0> whyLive;
  StringRef cmseInputLib;
  StringRef cmseOutputLib;
  ReportPolicy zBtiReport = ReportPolicy::None;
  StringRef zBtiReportSource;
  ReportPolicy zCetReport = ReportPolicy::None;
  ReportPolicy zPauthReport = ReportPolicy::None;
  ReportPolicy zGcsReport = ReportPolicy::None;
  StringRef zGcsReportSource;
  ReportPolicy zGcsReportDynamic = ReportPolicy::None;
  ReportPolicy zExecuteOnlyReport = ReportPolicy::None;
  ReportPolicy zZicfilpUnlabeledReport = ReportPolicy::None;
  ReportPolicy zZicfilpFuncSigReport = ReportPolicy::None;
  ReportPolicy zZicfissReport = ReportPolicy::None;
  StringRef thinLTOPrefixReplaceOld;
  StringRef thinLTOPrefixReplaceNew;
  StringRef thinLTOPrefixReplaceNativeObject;
  std::string rpath;
  SmallVector<VersionDefinition, 0> versionDefinitions;
  std::optional<DenseSet<StringRef>> retainSymbols;
  SmallVector<StringRef, 0> auxiliaryList;
  SmallVector<StringRef, 0> filterList;
  SmallVector<StringRef, 0> searchPaths;
  SmallVector<StringRef, 0> symbolOrderingFile;
  SmallVector<StringRef, 0> thinLTOModulesToCompile;
  SmallVector<StringRef, 0> undefined;
  SmallVector<SymbolVersion, 0> dynamicList;
  SmallVector<uint8_t, 0> buildIdVector;
  SmallVector<StringRef, 0> mllvmOpts;
  // The options only LTO reads (auld-lto.so's LtoConfig).
  StringRef dwoDir;
  StringRef ltoAAPipeline;
  StringRef ltoBasicBlockSections;
  StringRef ltoCSProfileFile;
  StringRef ltoNewPmPasses;
  StringRef optRemarksFilename;
  StringRef optRemarksPasses;
  StringRef optRemarksFormat;
  StringRef optStatsFilename;
  StringRef thinLTOCacheDir;
  StringRef thinLTOCachePolicy;
  StringRef dtltoDistributor;
  StringRef dtltoCompiler;
  std::pair<StringRef, StringRef> thinLTOObjectSuffixReplace;
  SmallVector<StringRef, 0> passPlugins;
  SmallVector<StringRef, 0> passPluginArgs;
  SmallVector<StringRef, 0> dtltoDistributorArgs;
  SmallVector<StringRef, 0> dtltoCompilerPrependArgs;
  SmallVector<StringRef, 0> dtltoCompilerArgs;
  // LLVM options that lld parses in readConfigs: (option, spelling).
  SmallVector<std::pair<std::string, StringRef>, 0> clangOptions;
  size_t numClangOptionsParsed = 0;
  std::optional<uint64_t> optRemarksHotnessThreshold = 0;
  unsigned ltoCgo;
  // LtoKind (LTOPlugin.h).
  uint8_t ltoKind;
  bool disableVerify = true;
  bool ltoBBAddrMap;
  bool ltoCSProfileGenerate;
  bool ltoDebugPassManager;
  bool ltoPartitionsUseThinLTOCache;
  bool ltoPGOWarnMismatch;
  bool ltoUniqueBasicBlockSectionNames;
  bool ltoValidateAllVtablesHaveTypeInfos;
  bool ltoWholeProgramVisibility;
  bool optRemarksWithHotness;
  bool thinLTOEmitImportsFiles;
  // Caller and callee sections with the weight of the edge, in lld's order.
  SmallVector<std::pair<std::pair<const InputSection *, const InputSection *>,
                        uint64_t>,
              0>
      callGraphProfile;
  bool cmseImplib = false;
  bool allowMultipleDefinition;
  bool fatLTOObjects;
  bool androidPackDynRelocs = false;
  bool asNeeded = false;
  bool armBe8 = false;
  // ARM features that an input's .ARM.attributes permit lld to use.
  bool armHasArmISA = false;
  bool armHasThumb2ISA = false;
  bool armHasBlx = false;
  bool armHasMovtMovw = false;
  bool armJ1J2BranchEncoding = false;
  bool armCMSESupport = false;
  ARMVFPArgKind armVFPArgs = ARMVFPArgKind::Default;
  bool target1Rel = false;
  bool mergeArmExidx = true;
  BsymbolicKind bsymbolic = BsymbolicKind::None;
  CGProfileSortKind callGraphProfileSort;
  bool branchToBranch = false;
  bool checkSections;
  std::optional<DebugCompressionType> compressDebugSections;
  SmallVector<std::tuple<GlobPattern, DebugCompressionType, unsigned>, 0>
      compressSections;
  bool cref;
  SmallVector<std::pair<GlobPattern, uint64_t>, 0> deadRelocInNonAlloc;
  bool debugNames;
  bool demangle = true;
  bool dependentLibraries;
  bool ehFrameHdr;
  bool emitLLVM;
  bool emitRelocs;
  bool enableNewDtags;
  bool enableNonContiguousRegions;
  bool executeOnly;
  bool exportDynamic;
  bool fixCortexA53Errata843419;
  bool fixCortexA8;
  bool formatBinary = false;
  bool gcSections;
  bool gdbIndex;
  bool gnuHash = false;
  bool gnuUnique;
  bool ignoreDataAddressEquality;
  bool ignoreFunctionAddressEquality;
  bool ltoEmitAsm;
  bool mmapOutputFile;
  bool nmagic;
  bool noinhibitExec;
  bool nostdlib;
  bool oFormatBinary;
  bool omagic;
  bool optEB = false;
  bool optEL = false;
  bool optimizeBBJumps;
  bool picThunk;
  bool pie;
  bool power10Stubs;
  StringRef printGcSections;
  bool printIcfSections;
  bool printMemoryUsage;
  std::optional<uint64_t> randomizeSectionPadding;
  bool rejectMismatch;
  bool relax;
  bool relaxGP;
  bool relocatable;
  bool resolveGroups;
  bool relrGlibc = false;
  bool relrPackDynRelocs = false;
  DenseSet<StringRef> saveTempsArgs;
  SmallVector<std::pair<GlobPattern, uint32_t>, 0> shuffleSections;
  bool singleRoRx;
  bool singleXoRx;
  bool shared;
  bool symbolic;
  bool isStatic = false;
  bool sysvHash = false;
  bool trace;
  bool thinLTOEmitIndexFiles;
  bool thinLTOIndexOnly;
  bool timeTraceEnabled;
  bool tocOptimize;
  bool pcRelOptimize;
  bool undefinedVersion;
  bool unique;
  bool useAndroidRelrTags = false;
  bool warnBackrefs;
  SmallVector<GlobPattern, 0> warnBackrefsExclude;
  bool warnCommon;
  bool warnMissingEntry;
  bool warnSymbolOrdering;
  bool writeAddends;
  bool zCombreloc;
  bool zCopyreloc;
  bool zDynamicUndefined;
  bool zForceBti;
  bool zForceIbt;
  bool zGlobal;
  bool zIfuncNoplt;
  bool zInitfirst;
  bool zInterpose;
  bool zKeepDataSectionPrefix;
  bool zKeepTextSectionPrefix;
  bool zLrodataAfterBss;
  bool zMarkPlt;
  bool zNoBtCfi;
  bool zNodefaultlib;
  bool zNodelete;
  bool zNodlopen;
  bool zNow;
  bool zOrigin;
  bool zPacPlt;
  bool zRelro;
  bool zRodynamic;
  bool zSectionHeader;
  bool zShstk;
  bool zStartStopGC;
  uint8_t zStartStopVisibility;
  bool zText;
  bool zRetpolineplt;
  bool zWxneeded;
  ZicfilpPolicy zZicfilp;
  ZicfissPolicy zZicfiss;
  DiscardPolicy discard;
  GnuStackKind zGnustack;
  ICFLevel icf;
  OrphanHandlingPolicy orphanHandling;
  SortSectionPolicy sortSection;
  StripPolicy strip;
  UnresolvedPolicy unresolvedSymbols;
  UnresolvedPolicy unresolvedSymbolsInShlib;
  Target2Policy target2;
  GcsPolicy zGcs;
  BuildIdKind buildId = BuildIdKind::None;
  SeparateSegmentKind zSeparate;
  ELFKind ekind = ELFNoneKind;
  uint16_t emachine = llvm::ELF::EM_NONE;
  std::optional<uint64_t> imageBase;
  uint64_t commonPageSize;
  uint64_t maxPageSize = 0;
  uint64_t zStackSize;
  unsigned ltoPartitions;
  unsigned ltoo;
  unsigned optimize;
  StringRef thinLTOJobs;
  unsigned timeTraceGranularity;
  int32_t splitStackAdjustSize;
  SmallVector<uint8_t, 0> packageMetadata;

  // The following config options do not directly correspond to any
  // particular command line options.

  // True if we need to pass through relocations in input files to the
  // output file. Usually false because we consume relocations.
  bool copyRelocs;
  // True if the target is ELF64. False if ELF32.
  bool is64;
  // True if the target is little-endian. False if big-endian.
  bool isLE;
  // The ELF spec defines two types of relocation table entries, RELA and
  // REL. We use the type the psABI specifies unless -z rel/rela is given.
  bool isRela;
  // True if we are creating position-independent code.
  bool isPic;
  // 4 for ELF32, 8 for ELF64.
  int wordsize;
  // Mode of MTE to write to the ELF note.
  int memtagMode;
  bool memtagHeap;
  bool memtagStack;
  bool memtagAndroidNote;
  uint32_t eflags = 0;
  unsigned threadCount;
  // If an input file equals a key, remap it to the value.
  DenseMap<StringRef, StringRef> remapInputs;
  // If an input file matches a wildcard pattern, remap it to the value.
  SmallVector<std::pair<GlobPattern, StringRef>, 0> remapInputsWildcards;
};

// Some index properties of a symbol are stored separately in this auxiliary
// struct to keep Symbol at 64 bytes. Entry 0 is "none".
struct SymbolAux {
  uint32_t gotIdx = -1;
  uint32_t pltIdx = -1;
  uint32_t tlsDescIdx = -1;
  uint32_t tlsGdIdx = -1;
  // The index in .dynsym, 0 if the symbol is not there.
  uint32_t dynsymIdx = 0;
};

struct DuplicateSymbol {
  const Symbol *sym;
  const InputFile *file;
  InputSection *section;
  uint64_t value;
};

struct WhyExtractRecord {
  std::string reference;
  const InputFile *file;
  const Symbol *sym;
};

// One entry of the layout (lld's script->sectionCommands): an output section
// or a symbol assignment.
struct Command {
  OutputSection *osec = nullptr;
  SymbolAssignment *assign = nullptr;
};

// Named pointers to the synthetic sections (lld's In); null if not created.
struct InStruct {
  ARMExidxSyntheticSection *armExidx = nullptr;
  PPC64LongBranchTargetSection *ppc64LongBranchTarget = nullptr;
  BssSection *bss = nullptr;
  BssSection *bssRelRo = nullptr;
  BuildIdSection *buildId = nullptr;
  DebugNamesSection *debugNames = nullptr;
  DynSymbolTableSection *dynSymTab = nullptr;
  DynamicSection *dynamic = nullptr;
  StringTableSection *dynStrTab = nullptr;
  EhFrameHeader *ehFrameHdr = nullptr;
  EhFrameSection *ehFrame = nullptr;
  GdbIndexSection *gdbIndex = nullptr;
  GnuHashTableSection *gnuHashTab = nullptr;
  GnuPropertySection *gnuProperty = nullptr;
  GnuStackSection *gnuStack = nullptr;
  GotSection *got = nullptr;
  GotPltSection *gotPlt = nullptr;
  HashTableSection *hashTab = nullptr;
  IBTPltSection *ibtPlt = nullptr;
  IgotPltSection *igotPlt = nullptr;
  IpltSection *iplt = nullptr;
  PltSection *plt = nullptr;
  RelocationSection *relaDyn = nullptr;
  RelocationSection *relaPlt = nullptr;
  RelrSection *relrDyn = nullptr;
  RelrSection *relrAuthDyn = nullptr;
  MemtagAndroidNote *memtagAndroidNote = nullptr;
  MemtagGlobalDescriptors *memtagGlobalDescriptors = nullptr;
  // PPC32: the empty section that tells each file's .got2 its output offset.
  SyntheticSection *ppc32Got2 = nullptr;
  SyntheticSection *riscvAttributes = nullptr;
  // ARM: .gnu.sgstubs, the CMSE secure gateway veneers.
  SyntheticSection *armCmseSGSection = nullptr;
  RelroPaddingSection *relroPadding = nullptr;
  StringTableSection *shStrTab = nullptr;
  StringTableSection *strTab = nullptr;
  SymbolTableSection *symTab = nullptr;
  SymtabShndxSection *symTabShndx = nullptr;
  VersionDefinitionSection *verDef = nullptr;
  VersionNeedSection *verNeed = nullptr;
  VersionTableSection *verSym = nullptr;
};

struct Ctx {
  ErrorHandler e;
  alignas(64) ThreadPool pool;
  StringSaver saver;
  Config arg;
  LinkerDriver driver;
  LinkerScript *script;
  std::unique_ptr<TargetInfo> target;

  struct OutSections {
    OutputSection *elfHeader = nullptr;
    OutputSection *programHeaders = nullptr;
    OutputSection *preinitArray = nullptr;
    OutputSection *initArray = nullptr;
    OutputSection *finiArray = nullptr;
  };
  OutSections out;

  // Some linker-generated symbols need to be created as Defined symbols.
  struct ElfSym {
    Symbol *bss;
    Symbol *etext1;
    Symbol *etext2;
    Symbol *edata1;
    Symbol *edata2;
    Symbol *end1;
    Symbol *end2;
    Symbol *globalOffsetTable;
    Symbol *relaIpltStart;
    Symbol *relaIpltEnd;
    Symbol *riscvGlobalPointer;
    Symbol *tlsModuleBase;
  };
  ElfSym sym{};
  std::unique_ptr<SymbolTable> symtab;

  SmallVector<ObjFile *, 0> objectFiles;
  SmallVector<SharedFile *, 0> sharedFiles;
  SmallVector<BinaryFile *, 0> binaryFiles;
  SmallVector<BitcodeFile *, 0> bitcodeFiles;
  SmallVector<BitcodeFile *, 0> lazyBitcodeFiles;
  BitcodeCompiler *lto = nullptr;
  bool ltoAllVtablesHaveTypeInfos = false;
  // The layout in order: every output section, then (scripts) assignments.
  SmallVector<Command, 0> sectionCommands;
  // The output sections with a section header, in header order.
  SmallVector<OutputSection *, 0> outputSections;
  // The linker's own input sections, in lld's creation order, and those lld
  // lists before the files' sections: PPC64 _savegpr0_* &c., then COMMON.
  SmallVector<SyntheticSection *, 0> syntheticSections;
  SmallVector<SyntheticSection *, 0> leadingSections;
  InStruct in;
  SmallVector<std::unique_ptr<PhdrEntry>, 0> phdrs;
  PhdrEntry *tlsPhdr = nullptr;
  // The mapped output file.
  uint8_t *bufferStart = nullptr;
  // The output buffer did not start as zeros (the pages of the file it
  // replaces): the writers clear what they do not write.
  bool reusedOutput = false;
  // Set when Writer::compressSections starts: where lld finds the place of
  // an error changes (getErrorPlace).
  bool compressing = false;
  SmallVector<SymbolAux, 0> symAux;
  // The sections with dynamic relocations, in output order (getDynRelRuns).
  SmallVector<DynRelRun, 0> dynRelRuns;
  bool dynRelRunsBuilt = false;
  // The same for ObjFile::authRelCounts.
  SmallVector<DynRelRun, 0> authRelRuns;
  bool authRelRunsBuilt = false;
  // The branches that thunks and erratum patches redirect, by section; null
  // if there is none.
  BranchFixups *branchFixups = nullptr;
  // Null unless -r on RISC-V appended a relocation.
  SynthesizedRelocs *synthesizedRelocs = nullptr;
  // Duplicate symbol candidates.
  SmallVector<DuplicateSymbol, 0> duplicates;
  // Symbols in a non-prevailing COMDAT group which should be changed to an
  // Undefined.
  SmallVector<std::pair<Symbol *, unsigned>, 0> nonPrevailingSyms;
  // A tuple of (reference, extractedFile, sym). Used by --why-extract=.
  SmallVector<WhyExtractRecord, 0> whyExtractRecords;
  // A mapping from a symbol to an InputFile referencing it backward. Used by
  // --warn-backrefs. Insertion-ordered, so reports do not depend on addresses.
  MapVector<const Symbol *, std::pair<const InputFile *, const InputFile *>>
      backwardReferences;
  // The number of leading files of objectFiles whose COMDAT groups are
  // decided: their sections can be created while resolution goes on.
  Progress objectsParsed;
  // Resolution made a shared symbol an Undefined (a reference with
  // non-default visibility): an earlier lazy definition can be needed again.
  bool sharedSymbolDemoted = false;
  // Inputs that preloadFiles has already mapped, by path.
  StringMap<MappedFile> preloaded;
  // If --reproduce is specified, all input files are written to this tar
  // archive.
  TarWriter *tar = nullptr;
  // Names of auxiliary output files (--why-extract etc.) written so far.
  DenseSet<std::string> auxiliaryFiles;
  // Symbols the linker defined (addOptionalRegular): exported if they are
  // not hidden and --export-dynamic is in effect.
  SmallVector<Symbol *, 0> synthesizedSymbols;
  InputFile *internalFile = nullptr;
  // A local Undefined named "", for relocations without a symbol.
  Symbol *dummySym = nullptr;
  // Used as a /DISCARD/ section and to mark sections that are not linked.
  InputSection *discardedSec;
  // The names of --symbol-ordering-file (ctx.arg.symbolOrderingFile).
  struct NameTable *symbolOrderTable = nullptr;
  // lld's ctx.inputSections without the synthetic sections; filled only for
  // --shuffle-sections.
  SmallVector<InputSection *, 0> shuffleCandidates;
  // True if we need to reserve two .got entries for local-dynamic TLS model.
  bool hasDynsym = false;
  std::atomic<bool> hasTlsIe{false};
  // True if an object file was compiled with -fsplit-stack.
  std::atomic<bool> hasSplitStack{false};
  std::atomic<bool> needsTlsLd{false};
  // ARM: the link's first .ARM.attributes section that parses, which the
  // output keeps.
  const ObjFile *armAttributesFile = nullptr;
  uint32_t armAttributesSec = 0;
  uint32_t vernauxNum = 0;
  std::optional<AArch64PauthAbiCoreInfo> aarch64PauthAbiCoreInfo;

  Ctx();
  // Opens an auxiliary output for writing, appending if it was opened before
  // in this link ("-" is stdout). Returns -1 and sets errno on failure.
  int openAuxiliaryFile(StringRef filename);
  // Writes data to a file openAuxiliaryFile returned, and closes it unless
  // more follows.
  void writeAuxiliaryFile(int fd, StringRef data, bool last = true);
};

inline ThreadPool &threadPool(Ctx &ctx) { return ctx.pool; }

// The first two elements of versionDefinitions represent VER_NDX_LOCAL and
// VER_NDX_GLOBAL. This helper returns other elements.
static inline ArrayRef<VersionDefinition> namedVersionDefs(Ctx &ctx) {
  return ArrayRef<VersionDefinition>(ctx.arg.versionDefinitions).slice(2);
}

struct ELFSyncStream : SyncStream {
  Ctx &ctx;
  ELFSyncStream(Ctx &ctx, DiagLevel level)
      : SyncStream(ctx.e, level), ctx(ctx) {}
};

template <class T>
  requires(!std::is_pointer_v<std::remove_reference_t<T>>)
inline const ELFSyncStream &operator<<(const ELFSyncStream &s, T &&v) {
  writeTo(s.os, std::forward<T>(v));
  return s;
}
inline const ELFSyncStream &operator<<(const ELFSyncStream &s, const char *v) {
  s.os += v;
  return s;
}

// Report a log if --verbose is specified.
ELFSyncStream Log(Ctx &ctx);
// Print a message to stdout.
ELFSyncStream Msg(Ctx &ctx);
// Report a warning. Upgraded to an error if --fatal-warnings is specified.
ELFSyncStream Warn(Ctx &ctx);
// Report an error that will suppress the output file generation. Downgraded to
// a warning if --noinhibit-exec is specified.
ELFSyncStream Err(Ctx &ctx);
// Report an error regardless of --noinhibit-exec.
ELFSyncStream ErrAlways(Ctx &ctx);
// Report a fatal error that exits immediately. This should generally be
// avoided.
ELFSyncStream Fatal(Ctx &ctx);
uint64_t errCount(Ctx &ctx);
ELFSyncStream InternalErr(Ctx &ctx, const uint8_t *buf);

inline DiagLevel toDiagLevel(ReportPolicy policy) {
  if (policy == ReportPolicy::Error)
    return DiagLevel::Err;
  else if (policy == ReportPolicy::Warning)
    return DiagLevel::Warn;
  return DiagLevel::None;
}

// Words of section contents in the output's byte order and word size.
inline void write16(Ctx &ctx, void *p, uint16_t v) {
  write16le(p, LLVM_LIKELY(ctx.arg.isLE) ? v : __builtin_bswap16(v));
}
inline void write32(Ctx &ctx, void *p, uint32_t v) {
  write32le(p, LLVM_LIKELY(ctx.arg.isLE) ? v : __builtin_bswap32(v));
}
inline void write64(Ctx &ctx, void *p, uint64_t v) {
  write64le(p, LLVM_LIKELY(ctx.arg.isLE) ? v : __builtin_bswap64(v));
}
inline void writeUint(Ctx &ctx, void *p, uint64_t v) {
  LLVM_LIKELY(ctx.arg.is64) ? write64(ctx, p, v) : write32(ctx, p, v);
}
// Words of an input file's contents, read before ctx.arg.isLE is known.
inline uint16_t read16(const void *p, bool be) {
  uint16_t v = read16le(p);
  return LLVM_LIKELY(!be) ? v : __builtin_bswap16(v);
}
inline uint32_t read32(const void *p, bool be) {
  uint32_t v = read32le(p);
  return LLVM_LIKELY(!be) ? v : __builtin_bswap32(v);
}
inline uint64_t read64(const void *p, bool be) {
  uint64_t v = read64le(p);
  return LLVM_LIKELY(!be) ? v : __builtin_bswap64(v);
}
// Words of section contents in the output's byte order.
inline uint16_t read16(Ctx &ctx, const void *p) {
  return read16(p, !ctx.arg.isLE);
}
inline uint32_t read32(Ctx &ctx, const void *p) {
  return read32(p, !ctx.arg.isLE);
}

// Calls f(std::bool_constant<BE>) for the output's byte order, once per loop;
// the big-endian instance stays out of line, leaving the caller's code as is.
template <class F>
LLVM_ATTRIBUTE_NOINLINE decltype(auto) invokeBigEndian(F &f) {
  return f(std::true_type());
}
template <class F> decltype(auto) invokeOnByteOrder(Ctx &ctx, F &&f) {
  if (LLVM_LIKELY(ctx.arg.isLE))
    return f(std::false_type());
  return invokeBigEndian(f);
}

// parallelFor whose tasks report through runDeferred, keyed by index: the
// diagnostics come out after the loop in index order.
template <class F>
void parallelForDiags(Ctx &ctx, size_t begin, size_t end, F fn,
                      size_t grain = 1) {
  DeferredDiags d;
  parallelFor(
      ctx, begin, end, [&](size_t i) { runDeferred(d, i, [&] { fn(i); }); },
      grain);
  ctx.e.replay(d);
}

// sizeof the record Rec (Sym, Rela, ...) of the output's class.
#define LLD_ELF_SIZEOF(ctx, Rec)                                               \
  ((ctx).arg.is64 ? sizeof(ELF64LE::Rec) : sizeof(ELF32LE::Rec))

// The kinds this linker links: ELF64LE; x32, i386, riscv32, arm(eb) and
// powerpc(le) (ELF32); aarch64_be and powerpc64 (ELF64BE).
inline bool isLinkableKind(ELFKind k, uint16_t machine) {
  return LLVM_LIKELY(k == ELF64LEKind) ||
         (k == ELF32LEKind &&
          (machine == llvm::ELF::EM_X86_64 || machine == llvm::ELF::EM_386 ||
           machine == llvm::ELF::EM_IAMCU || machine == llvm::ELF::EM_RISCV ||
           machine == llvm::ELF::EM_ARM || machine == llvm::ELF::EM_PPC)) ||
         (k == ELF32BEKind &&
          (machine == llvm::ELF::EM_ARM || machine == llvm::ELF::EM_PPC)) ||
         (k == ELF64BEKind && (machine == llvm::ELF::EM_AARCH64 ||
                               machine == llvm::ELF::EM_PPC64));
}

// The one "<feature> is not supported yet" error for an input or emulation
// whose kind and machine isLinkableKind rejects, or a machine of lld's only.
void errorUnsupportedTarget(Ctx &ctx, StringRef what);
} // namespace lld::elf

#endif
