//===- Driver.cpp - port of lld/ELF/Driver.cpp ----------------------------===//

#include "Driver.h"
#include "Archive.h"
#include "CallGraphSort.h"
#include "Config.h"
#include "DebugNames.h"
#include "GdbIndex.h"
#include "ICF.h"
#include "InputFiles.h"
#include "InputSection.h"
#include "LTO.h"
#include "LTOPlugin.h"
#include "LinkerScript.h"
#include "MapFile.h"
#include "MarkLive.h"
#include "Memtag.h"
#include "OutputSections.h"
#include "Relocatable.h"
#include "ScriptParser.h"
#include "SectionOrder.h"
#include "Support/Parallel.h"
#include "Support/Platform.h"
#include "Support/Tar.h"
#include "Support/TimeProfiler.h"
#include "Support/Timer.h"
#include "SymbolTable.h"
#include "Symbols.h"
#include "SyntheticSections.h"
#include "Target.h"
#include "Writer.h"
#include <cstdlib>
#include <fcntl.h>
#include <tuple>
#include <unistd.h>
#include <utility>

using namespace llvm::ELF;
using namespace lld::elf::opt;
using namespace lld;
using namespace lld::elf;

static void setConfigs(Ctx &ctx, opt::InputArgList &args);
static void readConfigs(Ctx &ctx, opt::InputArgList &args);

ELFSyncStream elf::Log(Ctx &ctx) { return {ctx, DiagLevel::Log}; }
ELFSyncStream elf::Msg(Ctx &ctx) { return {ctx, DiagLevel::Msg}; }
ELFSyncStream elf::Warn(Ctx &ctx) { return {ctx, DiagLevel::Warn}; }
ELFSyncStream elf::Err(Ctx &ctx) {
  return {ctx, ctx.arg.noinhibitExec ? DiagLevel::Warn : DiagLevel::Err};
}
ELFSyncStream elf::ErrAlways(Ctx &ctx) { return {ctx, DiagLevel::Err}; }
ELFSyncStream elf::Fatal(Ctx &ctx) { return {ctx, DiagLevel::Fatal}; }
uint64_t elf::errCount(Ctx &ctx) { return ctx.e.errorCount; }

ELFSyncStream elf::InternalErr(Ctx &ctx, const uint8_t *buf) {
  ELFSyncStream s(ctx, DiagLevel::Err);
  s << "internal linker error: ";
  return s;
}

Ctx::Ctx() : driver(*this) {
  discardedSec = make<InputSection>(nullptr, "", 0, 0, 0, 0, 0);
}

int Ctx::openAuxiliaryFile(StringRef filename) {
  bool first = auxiliaryFiles.insert(filename.str()).second;
  if (filename == "-") {
    if (!e.disableOutput)
      return 1;
#ifdef _WIN32
    filename = "NUL";
#else
    filename = "/dev/null";
#endif
  }
  return openFile(filename.str().c_str(),
                  O_WRONLY | O_CREAT | (first ? O_TRUNC : O_APPEND));
}

void Ctx::writeAuxiliaryFile(int fd, StringRef data, bool last) {
  if (fd == 1) {
    e.outs(data);
    return;
  }
  const char *p = data.data();
  size_t n = data.size();
  while (n) {
    ssize_t r = ::write(fd, p, n);
    if (r <= 0) {
      if (r < 0 && errno == EINTR)
        continue;
      break;
    }
    p += r;
    n -= r;
  }
  if (last)
    close(fd);
}

// The one error for kinds and machines other than those of isLinkableKind.
void elf::errorUnsupportedTarget(Ctx &ctx, StringRef what) {
  ErrAlways(ctx) << what
                 << ": targets other than x86-64, x32, i386, AArch64, ARM, "
                    "PowerPC, PowerPC64 and RISC-V are not supported yet";
}

static void initContext(Ctx &ctx, LinkerScript &script, StringRef arg0) {
  ctx.e.logName = args::getFilenameWithoutExe(arg0);
  ctx.e.errorLimitExceededMsg = "too many errors emitted, stopping now (use "
                                "--error-limit=0 to see all errors)";
  ctx.script = &script;
  ctx.symAux.emplace_back();
  ctx.symtab = std::make_unique<SymbolTable>(ctx);
  ctx.arg.progName = arg0;
}

bool elf::link(ArrayRef<const char *> args, bool exitEarly,
               bool disableOutput) {
  // This driver-specific context will be freed later by unsafeLldMain().
  auto *context = new Ctx;
  Ctx &ctx = *context;
  auto *script = new LinkerScript(ctx);

  setErrorHandler(&ctx.e);
  ctx.e.exitEarly = exitEarly;
  ctx.e.disableOutput = disableOutput;
#ifdef _WIN32
  ctx.e.colors = isConsole(2);
#else
  const char *term = getenv("TERM");
  ctx.e.colors = isatty(2) && term && StringRef(term) != "dumb";
#endif
  initContext(ctx, *script, args[0]);
  ctx.driver.linkerMain(args);

  return errCount(ctx) == 0;
}

// Parses a linker -m option.
static std::tuple<ELFKind, uint16_t, uint8_t> parseEmulation(Ctx &ctx,
                                                             StringRef emul) {
  uint8_t osabi = 0;
  StringRef s = emul;
  if (s.ends_with("_fbsd")) {
    s = s.drop_back(5);
    osabi = ELFOSABI_FREEBSD;
  }

  static const struct {
    StringRef name;
    ELFKind kind;
    uint16_t machine;
  } emulations[] = {
      {"aarch64elf", ELF64LEKind, EM_AARCH64},
      {"aarch64linux", ELF64LEKind, EM_AARCH64},
      {"aarch64elfb", ELF64BEKind, EM_AARCH64},
      {"aarch64linuxb", ELF64BEKind, EM_AARCH64},
      {"armelf", ELF32LEKind, EM_ARM},
      {"armelf_linux_eabi", ELF32LEKind, EM_ARM},
      {"armelfb", ELF32BEKind, EM_ARM},
      {"armelfb_linux_eabi", ELF32BEKind, EM_ARM},
      {"elf32_x86_64", ELF32LEKind, EM_X86_64},
      {"elf32btsmip", ELF32BEKind, EM_MIPS},
      {"elf32btsmipn32", ELF32BEKind, EM_MIPS},
      {"elf32ltsmip", ELF32LEKind, EM_MIPS},
      {"elf32ltsmipn32", ELF32LEKind, EM_MIPS},
      {"elf32lriscv", ELF32LEKind, EM_RISCV},
      {"elf32ppc", ELF32BEKind, EM_PPC},
      {"elf32ppclinux", ELF32BEKind, EM_PPC},
      {"elf32lppc", ELF32LEKind, EM_PPC},
      {"elf32lppclinux", ELF32LEKind, EM_PPC},
      {"elf32loongarch", ELF32LEKind, EM_LOONGARCH},
      {"elf64btsmip", ELF64BEKind, EM_MIPS},
      {"elf64ltsmip", ELF64LEKind, EM_MIPS},
      {"elf64lriscv", ELF64LEKind, EM_RISCV},
      {"elf64ppc", ELF64BEKind, EM_PPC64},
      {"elf64lppc", ELF64LEKind, EM_PPC64},
      {"elf_amd64", ELF64LEKind, EM_X86_64},
      {"elf_x86_64", ELF64LEKind, EM_X86_64},
      {"elf_i386", ELF32LEKind, EM_386},
      {"elf_iamcu", ELF32LEKind, EM_IAMCU},
      {"elf64_sparc", ELF64BEKind, EM_SPARCV9},
      {"msp430elf", ELF32LEKind, EM_MSP430},
      {"elf64_amdgpu", ELF64LEKind, EM_AMDGPU},
      {"elf64loongarch", ELF64LEKind, EM_LOONGARCH},
      {"elf64_s390", ELF64BEKind, EM_S390},
      {"hexagonelf", ELF32LEKind, EM_HEXAGON},
  };
  std::pair<ELFKind, uint16_t> ret = {ELFNoneKind, EM_NONE};
  for (auto &e : emulations)
    if (e.name == s)
      ret = {e.kind, e.machine};

  if (ret.first == ELFNoneKind)
    ErrAlways(ctx) << "unknown emulation: " << emul;
  if (ret.second == EM_MSP430)
    osabi = ELFOSABI_STANDALONE;
  else if (ret.second == EM_AMDGPU)
    osabi = ELFOSABI_AMDGPU_HSA;
  return std::make_tuple(ret.first, ret.second, osabi);
}

// llvm::identify_magic, reduced to the kinds addFile distinguishes.
enum class FileMagic {
  Unknown,
  Archive,
  ElfRelocatable,
  ElfShared,
  Bitcode,
  Other
};

static FileMagic identifyMagic(StringRef magic) {
  if (magic.size() < 4)
    return FileMagic::Unknown;
  auto startswith = [&](const char *s, size_t n) {
    return magic.size() >= n && memcmp(magic.data(), s, n) == 0;
  };
#define SW(lit) startswith(lit, sizeof(lit) - 1)
  switch ((unsigned char)magic[0]) {
  case 0x00:
    if (magic[1] == 0 || SW("\0asm"))
      return FileMagic::Other;
    break;
  case 0x01:
    if (SW("\x01\xDF") || SW("\x01\xF7"))
      return FileMagic::Other;
    break;
  case 0x03:
    if (SW("\x03\xF0\x00") || SW("\x03\x02\x23\x07"))
      return FileMagic::Other;
    break;
  case 0x07:
    if (SW("\x07\x23\x02\x03"))
      return FileMagic::Other;
    break;
  case 0x10:
    if (SW("\x10\xFF\x10\xAD"))
      return FileMagic::Other;
    break;
  case 0xDE: // 0x0B17C0DE = BC wraper
    if (SW("\xDE\xC0\x17\x0B"))
      return FileMagic::Bitcode;
    break;
  case 'B':
    if (SW("BC\xC0\xDE"))
      return FileMagic::Bitcode;
    break;
  case 'C':
    if (SW("CCOB") || SW("CPCH"))
      return FileMagic::Other;
    break;
  case 0x5A:
    if (SW("\x5A\x4C\x81\x99\x83\x88\x6E\x15"))
      return FileMagic::Other;
    break;
  case '!':
    if (SW("!<arch>\n") || SW("!<thin>\n"))
      return FileMagic::Archive;
    break;
  case '<':
    if (SW("<bigaf>\n"))
      return FileMagic::Other;
    break;
  case '\177':
    if (SW("\177ELF") && magic.size() >= 18) {
      bool data2MSB = magic[5] == 2;
      unsigned high = data2MSB ? 16 : 17;
      unsigned low = data2MSB ? 17 : 16;
      if (magic[high] == 0) {
        switch (magic[low]) {
        default:
          return FileMagic::Other;
        case 1:
          return FileMagic::ElfRelocatable;
        case 3:
          return FileMagic::ElfShared;
        }
      }
      // It's still some type of ELF file.
      return FileMagic::Other;
    }
    break;
  case 0xCA:
    if ((SW("\xCA\xFE\xBA\xBE") || SW("\xCA\xFE\xBA\xBF")) &&
        magic.size() >= 8 && magic[7] < 43)
      return FileMagic::Other;
    break;
  case 0xFE:
  case 0xCE:
  case 0xCF: {
    uint32_t type = 0;
    if (SW("\xFE\xED\xFA\xCE") || SW("\xFE\xED\xFA\xCF")) {
      size_t minSize = magic[3] == char(0xCE) ? 28 : 32;
      if (magic.size() >= minSize)
        type = __builtin_bswap32(read32le(magic.data() + 12));
    } else if (SW("\xCE\xFA\xED\xFE") || SW("\xCF\xFA\xED\xFE")) {
      size_t minSize = magic[0] == char(0xCE) ? 28 : 32;
      if (magic.size() >= minSize)
        type = read32le(magic.data() + 12);
    }
    if (type >= 1 && type <= 12)
      return FileMagic::Other;
    break;
  }
  case 0xF0: // PowerPC Windows
  case 0x83: // Alpha 32-bit
  case 0x84: // Alpha 64-bit
  case 0x66: // MPS R4000 Windows
  case 0x50: // mc68K
    if (SW("\x50\xed\x55\xba"))
      return FileMagic::Other;
    [[fallthrough]];
  case 0x4c: // 80386 Windows
  case 0xc4: // ARMNT Windows
    if (magic[1] == 0x01)
      return FileMagic::Other;
    [[fallthrough]];
  case 0x90: // PA-RISC Windows
  case 0x68: // mc68K Windows
    if (magic[1] == 0x02)
      return FileMagic::Other;
    break;
  case 'M':
    if (SW("MZ") && magic.size() >= 0x3c + 4) {
      uint32_t off = read32le(magic.data() + 0x3c);
      if (magic.substr(off).starts_with(StringRef("PE\0\0", 4)))
        return FileMagic::Other;
    }
    if (SW("Microsoft C/C++ MSF 7.00\r\n") || SW("MDMP"))
      return FileMagic::Other;
    break;
  case 0x64: // x86-64 or ARM64 Windows.
    if (magic[1] == char(0x86) || magic[1] == char(0xaa))
      return FileMagic::Other;
    break;
  case 0x2d: // YAML '-' MachO TBD.
    if (SW("--- !tapi") || SW("---\narchs:"))
      return FileMagic::Other;
    break;
  case 0x7b: // JSON '{' MachO TBD.
    return FileMagic::Other;
  case 'D': // DirectX container file - DXBC
    if (SW("DXBC"))
      return FileMagic::Other;
    break;
  case 0x41: // ARM64EC windows
  case 0x4e: // ARM64X windows
    if (magic[1] == char(0xA6))
      return FileMagic::Other;
    break;
  case '_':
    if (SW("__CLANG_OFFLOAD_BUNDLE__"))
      return FileMagic::Other;
    break;
  default:
    break;
  }
#undef SW
  return FileMagic::Unknown;
}

// Enumerates the members of an archive and decides what each one gives: the
// first touch of its pages.
static void enumerateMembers(Ctx &ctx, LoadJob &job) {
  ArenaVec<ArchiveMember> members;
  std::string err;
  if (!getArchiveMembers(job.mbref, members, err, job.numSymbols))
    Fatal(ctx) << job.mbref.getBufferIdentifier() << ": " << err;
  auto *kinds = allocN<LoadJob::Kind>(members.size);
  for (size_t k = 0; k != members.size; ++k) {
    FileMagic m = identifyMagic(members[k].mb.getBuffer());
    kinds[k] = m == FileMagic::Bitcode          ? LoadJob::Bitcode
               : m == FileMagic::ElfRelocatable ? LoadJob::Obj
               : job.inWholeArchive             ? LoadJob::Obj
                                                : LoadJob::Other;
  }
  job.members = {members.data, members.size};
  job.memberKinds = kinds;
}

// The file of an input or an archive member, before loadFile reads it.
// A member that is neither ET_REL nor bitcode gives an InternalKind stub.
static InputFile *createFile(Ctx &ctx, const LoadJob &job, MemoryBufferRef mb,
                             LoadJob::Kind kind) {
  const bool member = job.kind == LoadJob::Archive;
  const bool lazy = member ? !job.inWholeArchive : job.lazy;
  InputFile *f;
  switch (kind) {
  case LoadJob::Obj:
    f = make<ObjFile>(ctx, mb);
    f->lazy = lazy;
    break;
  case LoadJob::Bitcode:
    f = make<BitcodeFile>(ctx, mb);
    f->lazy = lazy;
    break;
  case LoadJob::Shared: {
    StringRef path = mb.getBufferIdentifier();
    auto *so = make<SharedFile>(
        ctx, mb, job.withLOption ? path::filename(path) : path);
    so->isNeeded = !job.asNeeded;
    f = so;
    break;
  }
  case LoadJob::Binary:
    f = make<BinaryFile>(ctx, mb);
    break;
  default:
    f = make<InputFile>(ctx, InputFile::InternalKind, mb);
  }
  if (member)
    f->archiveName = job.path;
  f->groupId = job.groupId;
  return f;
}

// Reads a file that createFile made and interns its global names; with
// --fat-lto-objects an object with .llvm.lto becomes a BitcodeFile.
template <class F>
static void loadFile(Ctx &ctx, InputFile *&f, F offsetInArchive) {
  if (auto *obj = dyn_cast<ObjFile>(f)) {
    if (obj->readKind()) {
      obj->init();
      if (LLVM_UNLIKELY(ctx.arg.fatLTOObjects)) {
        if (StringRef bc = findFatLTOBitcode(*obj); !bc.empty()) {
          auto *bf =
              make<BitcodeFile>(ctx, MemoryBufferRef(bc, obj->getName()));
          bf->archiveName = obj->archiveName;
          bf->lazy = obj->lazy;
          bf->groupId = obj->groupId;
          f = bf;
          bf->load(/*fatLTOObject=*/true, offsetInArchive());
          return;
        }
      }
      obj->internSymbols();
    }
  } else if (auto *so = dyn_cast<SharedFile>(f)) {
    if (so->readKind()) {
      so->init();
      so->internSymbols();
    }
  } else if (auto *bc = dyn_cast<BitcodeFile>(f)) {
    bc->load(/*fatLTOObject=*/false, offsetInArchive());
  } else if (f->kind() == InputFile::InternalKind) {
    Warn(ctx) << f->archiveName << ": archive member '" << f->getName()
              << "' is neither ET_REL nor LLVM bitcode";
  }
}

// Appends the files of a job to `out`: the input, or one per archive member.
void LinkerDriver::createInputFiles(const LoadJob &job,
                                    SmallVectorImpl<InputFile *> &out) {
  if (job.kind != LoadJob::Archive) {
    out.push_back(createFile(ctx, job, job.mbref, job.kind));
    return;
  }
  unsigned n = 0;
  for (size_t k = 0; k != job.members.size(); ++k) {
    const ArchiveMember &m = job.members[k];
    // --reproduce: the members of a thin archive are files of their own.
    if (ctx.tar && m.thinPath)
      ctx.tar->append(relativeToRoot(m.thinPath), m.mb.getBuffer());
    out.push_back(createFile(ctx, job, m.mb, job.memberKinds[k]));
    n += job.memberKinds[k] != LoadJob::Other;
  }
  archiveFiles.emplace_back(job.path, n);
}

// Opens a file and create a file object. Path has to be resolved already.
void LinkerDriver::addFile(StringRef path, bool withLOption) {
  std::optional<MemoryBufferRef> buffer = readFile(ctx, path);
  if (!buffer)
    return;
  MemoryBufferRef mbref = *buffer;

  LoadJob::Kind kind = LoadJob::Binary;
  if (!ctx.arg.formatBinary) {
    switch (identifyMagic(mbref.getBuffer())) {
    case FileMagic::Unknown:
      readLinkerScript(ctx, mbref);
      return;
    case FileMagic::Archive:
      kind = LoadJob::Archive;
      break;
    case FileMagic::ElfRelocatable:
      kind = LoadJob::Obj;
      break;
    case FileMagic::Bitcode:
      kind = LoadJob::Bitcode;
      break;
    case FileMagic::ElfShared:
      if (ctx.arg.isStatic) {
        Err(ctx) << "attempted static link of dynamic object " << path;
        return;
      }
      kind = LoadJob::Shared;
      break;
    default:
      Err(ctx) << path << ": unknown file type";
      return;
    }
  }
  LoadJob job{mbref,         path,        kind,       inWholeArchive, inLib,
              ctx.arg.asNeeded, withLOption, nextGroupId};
  if (!isInGroup)
    ++nextGroupId;
  // createFiles loads all inputs in one parallel batch; a file added later
  // (a dependent library) is loaded now and resolved after the others.
  if (!filesLoaded) {
    loadJobs.push_back(job);
    return;
  }
  if (kind == LoadJob::Archive)
    enumerateMembers(ctx, job);
  SmallVector<InputFile *, 0> late;
  createInputFiles(job, late);
  for (size_t i = 0; i != late.size(); ++i) {
    InputFile *&f = late[i];
    loadFile(ctx, f, [&] {
      return i < job.members.size() ? job.members[i].offset : 0;
    });
    if (f->kind() != InputFile::InternalKind)
      lateFiles.push_back(f);
  }
}

void LinkerDriver::addFile(ELFFileBase *ef) { files.push_back(ef); }

// Add a given library by searching it from input search paths.
void LinkerDriver::addLibrary(StringRef name) {
  if (std::optional<std::string> path = searchLibrary(ctx, name))
    addFile(ctx.saver.save(*path), /*withLOption=*/true);
  else
    ctx.e.error("unable to find library -l" + name, ErrorTag::LibNotFound,
                {name});
}

// Some command line options or some combinations of them are not allowed.
// This function checks for such errors.
static void checkOptions(Ctx &ctx) {
  if (ctx.arg.emachine == EM_ARM) {
    if (!ctx.arg.cmseImplib) {
      if (!ctx.arg.cmseInputLib.empty())
        ErrAlways(ctx) << "--in-implib may not be used without --cmse-implib";
      if (!ctx.arg.cmseOutputLib.empty())
        ErrAlways(ctx) << "--out-implib may not be used without --cmse-implib";
    }
    if (ctx.arg.fixCortexA8 && !ctx.arg.isLE)
      ErrAlways(ctx)
          << "--fix-cortex-a8 is not supported on big endian targets";
  } else {
    if (ctx.arg.cmseImplib)
      ErrAlways(ctx) << "--cmse-implib is only supported on ARM targets";
    if (!ctx.arg.cmseInputLib.empty())
      ErrAlways(ctx) << "--in-implib is only supported on ARM targets";
    if (!ctx.arg.cmseOutputLib.empty())
      ErrAlways(ctx) << "--out-implib is only supported on ARM targets";
    if (ctx.arg.fixCortexA8)
      ErrAlways(ctx) << "--fix-cortex-a8 is only supported on ARM targets";
    if (ctx.arg.armBe8)
      ErrAlways(ctx) << "--be8 is only supported on ARM targets";
  }

  if (ctx.arg.emachine != EM_AARCH64) {
    if (ctx.arg.executeOnly)
      ErrAlways(ctx) << "--execute-only is only supported on AArch64 targets";
    if (ctx.arg.fixCortexA53Errata843419)
      ErrAlways(ctx) << "--fix-cortex-a53-843419 is only supported on AArch64";
    if (ctx.arg.zPacPlt)
      ErrAlways(ctx) << "-z pac-plt only supported on AArch64";
    if (ctx.arg.zForceBti)
      ErrAlways(ctx) << "-z force-bti only supported on AArch64";
    if (ctx.arg.zBtiReport != ReportPolicy::None)
      ErrAlways(ctx) << "-z bti-report only supported on AArch64";
    if (ctx.arg.zPauthReport != ReportPolicy::None)
      ErrAlways(ctx) << "-z pauth-report only supported on AArch64";
    if (ctx.arg.zGcsReport != ReportPolicy::None)
      ErrAlways(ctx) << "-z gcs-report only supported on AArch64";
    if (ctx.arg.zGcsReportDynamic != ReportPolicy::None)
      ErrAlways(ctx) << "-z gcs-report-dynamic only supported on AArch64";
    if (ctx.arg.zGcs != GcsPolicy::Implicit)
      ErrAlways(ctx) << "-z gcs only supported on AArch64";
  }

  if (ctx.arg.emachine != EM_AARCH64 && ctx.arg.emachine != EM_ARM &&
      ctx.arg.zExecuteOnlyReport != ReportPolicy::None)
    ErrAlways(ctx)
        << "-z execute-only-report only supported on AArch64 and ARM";

  if (ctx.arg.emachine != EM_PPC64) {
    if (ctx.arg.tocOptimize)
      ErrAlways(ctx) << "--toc-optimize is only supported on PowerPC64 targets";
    if (ctx.arg.pcRelOptimize)
      ErrAlways(ctx)
          << "--pcrel-optimize is only supported on PowerPC64 targets";
  }

  if (ctx.arg.emachine != EM_RISCV) {
    if (ctx.arg.relaxGP)
      ErrAlways(ctx) << "--relax-gp is only supported on RISC-V targets";
    if (ctx.arg.zZicfilpUnlabeledReport != ReportPolicy::None)
      ErrAlways(ctx) << "-z zicfilip-unlabeled-report is only supported on "
                        "RISC-V targets";
    if (ctx.arg.zZicfilpFuncSigReport != ReportPolicy::None)
      ErrAlways(ctx) << "-z zicfilip-func-sig-report is only supported on "
                        "RISC-V targets";
    if (ctx.arg.zZicfissReport != ReportPolicy::None)
      ErrAlways(ctx) << "-z zicfiss-report is only supported on RISC-V targets";
    if (ctx.arg.zZicfilp != ZicfilpPolicy::Implicit)
      ErrAlways(ctx) << "-z zicfilp is only supported on RISC-V targets";
    if (ctx.arg.zZicfiss != ZicfissPolicy::Implicit)
      ErrAlways(ctx) << "-z zicfiss is only supported on RISC-V targets";
  }

  if (ctx.arg.emachine != EM_386 && ctx.arg.emachine != EM_X86_64 &&
      ctx.arg.zCetReport != ReportPolicy::None)
    ErrAlways(ctx) << "-z cet-report only supported on X86 and X86_64";

  if (ctx.arg.zMarkPlt) {
    if (ctx.arg.emachine != EM_X86_64)
      ErrAlways(ctx) << "-z mark-plt only supported on X86_64";
    else if (!ctx.arg.isRela)
      ErrAlways(ctx) << "-z mark-plt requires -z rela";
  }

  if (ctx.arg.pie && ctx.arg.shared)
    ErrAlways(ctx) << "-shared and -pie may not be used together";

  if (!ctx.arg.shared && !ctx.arg.filterList.empty())
    ErrAlways(ctx) << "-F may not be used without -shared";

  if (!ctx.arg.shared && !ctx.arg.auxiliaryList.empty())
    ErrAlways(ctx) << "-f may not be used without -shared";

  if (ctx.arg.strip == StripPolicy::All && ctx.arg.emitRelocs)
    ErrAlways(ctx) << "--strip-all and --emit-relocs may not be used together";

  if (ctx.arg.zText && ctx.arg.zIfuncNoplt)
    ErrAlways(ctx) << "-z text and -z ifunc-noplt may not be used together";

  if (ctx.arg.relocatable) {
    if (ctx.arg.shared)
      ErrAlways(ctx) << "-r and -shared may not be used together";
    if (ctx.arg.gdbIndex)
      ErrAlways(ctx) << "-r and --gdb-index may not be used together";
    if (ctx.arg.icf != ICFLevel::None)
      ErrAlways(ctx) << "-r and --icf may not be used together";
    if (ctx.arg.pie)
      ErrAlways(ctx) << "-r and -pie may not be used together";
    if (ctx.arg.exportDynamic)
      ErrAlways(ctx) << "-r and --export-dynamic may not be used together";
    if (ctx.arg.debugNames)
      ErrAlways(ctx) << "-r and --debug-names may not be used together";
    if (!ctx.arg.zSectionHeader)
      ErrAlways(ctx) << "-r and -z nosectionheader may not be used together";
  }

  if (ctx.arg.executeOnly) {
    if (ctx.arg.singleRoRx && !ctx.script->hasSectionsCommand)
      ErrAlways(ctx)
          << "--execute-only and --no-rosegment cannot be used together";
  }

  if (ctx.arg.zRetpolineplt && ctx.arg.zForceIbt)
    ErrAlways(ctx) << "-z force-ibt may not be used with -z retpolineplt";
}

static const char *getReproduceOption(opt::InputArgList &args) {
  if (auto *arg = args.getLastArg(OPT_reproduce))
    return arg->getValue();
  return getenv("LLD_REPRODUCE");
}

// The value paired with the last -z among `names`, or `ret`; claims them all.
template <class T>
static T getZLast(opt::InputArgList &args, T ret,
                  std::initializer_list<std::pair<StringRef, T>> names) {
  for (auto *arg : args.filtered(OPT_z))
    for (const auto &[name, value] : names)
      if (name == arg->getValue()) {
        ret = value;
        arg->claimed = true;
      }
  return ret;
}

static bool hasZOption(opt::InputArgList &args, StringRef key) {
  return getZLast(args, false, {{key, true}});
}

static bool getZFlag(opt::InputArgList &args, StringRef k1, StringRef k2,
                     bool defaultValue) {
  return getZLast(args, defaultValue, {{k1, true}, {k2, false}});
}

// The value of the last -z key=name, or `ret`; an unknown name is an error.
template <class T>
static T getZEnum(Ctx &ctx, opt::InputArgList &args, StringRef key, T ret,
                  std::initializer_list<std::pair<StringRef, T>> names) {
  for (auto *arg : args.filtered(OPT_z)) {
    auto [k, v] = StringRef(arg->getValue()).split('=');
    if (k != key)
      continue;
    arg->claimed = true;
    auto it = find_if(names, [&](auto &p) { return p.first == v; });
    if (it != names.end())
      ret = it->second;
    else
      Err(ctx) << "unknown -z " << key << "= value '" << v << "'";
  }
  return ret;
}

// The index in `values` of the last value of option `id`, `def` if there is
// none; an unknown value is the error "unknown <what>: <value>" and gives 0.
static unsigned checkValue(Ctx &ctx, opt::InputArgList &args, unsigned id,
                           const char *what,
                           std::initializer_list<StringRef> values,
                           unsigned def = 0) {
  opt::Arg *arg = args.getLastArg(id);
  if (!arg)
    return def;
  StringRef s = arg->getValue();
  if (auto it = std::find(values.begin(), values.end(), s); it != values.end())
    return it - values.begin();
  ErrAlways(ctx) << "unknown " << what << ": " << s;
  return 0;
}

// Report a warning for an unknown -z option.
static void checkZOptions(Ctx &ctx, opt::InputArgList &args) {
  // This function is called before getTarget(), when certain options are not
  // initialized yet. Claim them here.
  args::getZOptionValue(args, OPT_z, "max-page-size", 0);
  args::getZOptionValue(args, OPT_z, "common-page-size", 0);
  getZFlag(args, "rel", "rela", false);
  getZFlag(args, "dynamic-undefined-weak", "nodynamic-undefined-weak", false);
  for (auto *arg : args.filtered(OPT_z))
    if (!arg->claimed)
      Warn(ctx) << "unknown -z value '" << StringRef(arg->getValue()) << "'";
}

constexpr const char *saveTempsValues[] = {
    "resolution", "preopt",     "promote", "internalize",  "import",
    "opt",        "precodegen", "prelink", "combinedindex"};

void LinkerDriver::linkerMain(ArrayRef<const char *> argsArr) {
  Timer argsTimer("args");
  opt::InputArgList args = parseArgs(ctx, argsArr.slice(1));

  // Interpret these flags early because Err/Warn depend on them.
  ctx.e.errorLimit = args::getInteger(args, OPT_error_limit, 20);
  ctx.e.fatalWarnings =
      args.hasFlag(OPT_fatal_warnings, OPT_no_fatal_warnings, false) &&
      !args.hasArg(OPT_no_warnings);
  ctx.e.suppressWarnings = args.hasArg(OPT_no_warnings);
  ctx.arg.noinhibitExec = args.hasArg(OPT_noinhibit_exec);
  // Before the first readFile, which records paths only for it.
  ctx.arg.dependencyFile = args.getLastArgValue(OPT_dependency_file);

  // Handle -help
  if (args.hasArg(OPT_help)) {
    printHelp(ctx);
    return;
  }

  // Handle -v or -version.
  if (args.hasArg(OPT_v) || args.hasArg(OPT_version))
    Msg(ctx) << getLLDVersion() << " (compatible with GNU linkers)";

  if (const char *path = getReproduceOption(args)) {
    // Note that --reproduce is a debug option so you can ignore it
    // if you are trying to understand the whole picture of the code.
    if (std::unique_ptr<TarWriter> writer =
            TarWriter::create(path, path::stem(path))) {
      ctx.tar = writer.release();
      ctx.tar->append("response.txt", createResponseFile(args));
      ctx.tar->append("version.txt", getLLDVersion() + "\n");
      StringRef ltoSampleProfile = args.getLastArgValue(OPT_lto_sample_profile);
      if (!ltoSampleProfile.empty())
        readFile(ctx, ltoSampleProfile);
    } else {
      ErrAlways(ctx) << "--reproduce: cannot open " << path;
    }
  }

  readConfigs(ctx, args);
  checkZOptions(ctx, args);

  // The behavior of -v or --version is a bit strange, but this is
  // needed for compatibility with GNU linkers.
  if (args.hasArg(OPT_v) && !args.hasArg(OPT_INPUT))
    return;
  if (args.hasArg(OPT_version))
    return;

  // Initialize time trace profiler.
  if (ctx.arg.timeTraceEnabled)
    timeTraceProfilerInitialize(ctx.arg.timeTraceGranularity, ctx.arg.progName);

  {
    TimeTraceScope timeScope("ExecuteLinker");

    createFiles(args);
    if (errCount(ctx))
      return;

    inferMachineType();
    setConfigs(ctx, args);
    checkOptions(ctx);
    if (errCount(ctx))
      return;

    link(args);
  }

  // LTO cleanup may create time trace events. Wait for it to complete before
  // writing the time trace data.
  if (ctx.lto) {
    ctx.lto->waitForLTOCleanup();
    if (ctx.arg.timeTraceEnabled)
      importLtoTimeTrace(ctx);
  }

  if (ctx.arg.timeTraceEnabled) {
    std::string err = timeTraceProfilerWrite(
        args.getLastArgValue(OPT_time_trace_eq), ctx.arg.outputFile);
    if (!err.empty())
      ErrAlways(ctx) << err;
    timeTraceProfilerCleanup();
  }
}

static std::string getRpath(opt::InputArgList &args) {
  SmallVector<StringRef, 0> v = args::getStrings(args, OPT_rpath);
  return join(v, ":");
}

// Determines what we should do if there are remaining unresolved
// symbols after the name resolution.
static void setUnresolvedSymbolPolicy(Ctx &ctx, opt::InputArgList &args) {
  UnresolvedPolicy errorOrWarn = args.hasFlag(OPT_error_unresolved_symbols,
                                              OPT_warn_unresolved_symbols, true)
                                     ? UnresolvedPolicy::ReportError
                                     : UnresolvedPolicy::Warn;
  // -shared implies --unresolved-symbols=ignore-all because missing
  // symbols are likely to be resolved at runtime.
  bool diagRegular = !ctx.arg.shared, diagShlib = !ctx.arg.shared;

  for (const opt::Arg *arg : args) {
    switch (arg->id) {
    case OPT_unresolved_symbols: {
      StringRef s = arg->getValue();
      if (s == "ignore-all") {
        diagRegular = false;
        diagShlib = false;
      } else if (s == "ignore-in-object-files") {
        diagRegular = false;
        diagShlib = true;
      } else if (s == "ignore-in-shared-libs") {
        diagRegular = true;
        diagShlib = false;
      } else if (s == "report-all") {
        diagRegular = true;
        diagShlib = true;
      } else {
        ErrAlways(ctx) << "unknown --unresolved-symbols value: " << s;
      }
      break;
    }
    case OPT_no_undefined:
      diagRegular = true;
      break;
    case OPT_z:
      if (StringRef(arg->getValue()) == "defs")
        diagRegular = true;
      else if (StringRef(arg->getValue()) == "undefs")
        diagRegular = false;
      else
        break;
      arg->claimed = true;
      break;
    case OPT_allow_shlib_undefined:
      diagShlib = false;
      break;
    case OPT_no_allow_shlib_undefined:
      diagShlib = true;
      break;
    }
  }

  ctx.arg.unresolvedSymbols =
      diagRegular ? errorOrWarn : UnresolvedPolicy::Ignore;
  ctx.arg.unresolvedSymbolsInShlib =
      diagShlib ? errorOrWarn : UnresolvedPolicy::Ignore;
}

static int getMemtagMode(Ctx &ctx, opt::InputArgList &args) {
  int memtagMode = getZEnum<int>(ctx, args, "memtag-mode", NT_MEMTAG_LEVEL_NONE,
                                 {{"none", NT_MEMTAG_LEVEL_NONE},
                                  {"sync", NT_MEMTAG_LEVEL_SYNC},
                                  {"async", NT_MEMTAG_LEVEL_ASYNC}});
  if (memtagMode == NT_MEMTAG_LEVEL_NONE) {
    if (ctx.arg.memtagStack)
      Warn(ctx) << "-z memtag-mode is none, leaving "
                   "-z memtag-stack a no-op";
    if (ctx.arg.memtagHeap)
      Warn(ctx) << "-z memtag-mode is none, leaving "
                   "-z memtag-heap a no-op";
    if (ctx.arg.memtagAndroidNote)
      Warn(ctx) << "-z memtag-mode is none, leaving "
                   "--android-memtag-note a no-op";
  }
  return memtagMode;
}

static void parsePackageMetadata(Ctx &ctx, const opt::Arg &arg) {
  unsigned c0, c1;
  SmallVector<uint8_t, 0> decoded;
  StringRef s = arg.getValue();
  for (size_t i = 0, e = s.size(); i != e; ++i) {
    if (s[i] != '%') {
      decoded.push_back(s[i]);
    } else if (i + 2 < e && (c1 = hexDigitValue(s[i + 1])) != -1u &&
               (c0 = hexDigitValue(s[i + 2])) != -1u) {
      decoded.push_back(uint8_t(c1 * 16 + c0));
      i += 2;
    } else {
      ErrAlways(ctx) << arg.getSpelling() << ": invalid % escape at byte " << i
                     << "; supports only %[0-9a-fA-F][0-9a-fA-F]";
      return;
    }
  }
  ctx.arg.packageMetadata = std::move(decoded);
}

static uint64_t parseSectionAddress(Ctx &ctx, StringRef s,
                                    opt::InputArgList &args,
                                    const opt::Arg &arg) {
  uint64_t va = 0;
  s.consume_front("0x");
  if (!to_integer(s, va, 16))
    ErrAlways(ctx) << "invalid argument: " << arg.getAsString(args);
  return va;
}

static StringMap<uint64_t> getSectionStartMap(Ctx &ctx,
                                              opt::InputArgList &args) {
  StringMap<uint64_t> ret;
  for (auto *arg : args.filtered(OPT_section_start)) {
    StringRef name;
    StringRef addr;
    std::tie(name, addr) = StringRef(arg->getValue()).split('=');
    ret[name] = parseSectionAddress(ctx, addr, args, *arg);
  }

  if (auto *arg = args.getLastArg(OPT_Ttext))
    ret[".text"] = parseSectionAddress(ctx, arg->getValue(), args, *arg);
  if (auto *arg = args.getLastArg(OPT_Tdata))
    ret[".data"] = parseSectionAddress(ctx, arg->getValue(), args, *arg);
  if (auto *arg = args.getLastArg(OPT_Tbss))
    ret[".bss"] = parseSectionAddress(ctx, arg->getValue(), args, *arg);
  return ret;
}

static std::pair<BuildIdKind, SmallVector<uint8_t, 0>>
getBuildId(Ctx &ctx, opt::InputArgList &args) {
  auto *arg = args.getLastArg(OPT_build_id);
  if (!arg)
    return {BuildIdKind::None, {}};

  StringRef s = arg->getValue();
  if (s == "fast")
    return {BuildIdKind::Fast, {}};
  if (s == "md5")
    return {BuildIdKind::Md5, {}};
  if (s == "sha1" || s == "tree")
    return {BuildIdKind::Sha1, {}};
  if (s == "uuid")
    return {BuildIdKind::Uuid, {}};
  if (s.starts_with("0x"))
    return {BuildIdKind::Hexstring, parseHex(s.substr(2))};

  if (s != "none")
    ErrAlways(ctx) << "unknown --build-id style: " << s;
  return {BuildIdKind::None, {}};
}

// --bp-* section ordering is a non-goal: any use is reported once.
static void parseBPOrdererOptions(Ctx &ctx, opt::InputArgList &args) {
  if (args.hasArg(OPT_bp_compression_sort_section, OPT_bp_compression_sort,
                  OPT_bp_startup_sort,
                  OPT_bp_compression_sort_startup_functions, OPT_irpgo_profile))
    ErrAlways(ctx) << "--bp-* section ordering is not supported yet";
}

static DebugCompressionType getCompressionType(Ctx &ctx, StringRef s,
                                               StringRef option) {
  DebugCompressionType type = s == "zlib"   ? DebugCompressionType::Zlib
                              : s == "zstd" ? DebugCompressionType::Zstd
                                            : DebugCompressionType::None;
  if (type == DebugCompressionType::None) {
    if (s != "none")
      ErrAlways(ctx) << "unknown " << option << " value: " << s;
  }
  return type;
}

static std::pair<StringRef, StringRef>
getOldNewOptions(Ctx &ctx, opt::InputArgList &args, unsigned id) {
  auto *arg = args.getLastArg(id);
  if (!arg)
    return {"", ""};

  StringRef s = arg->getValue();
  std::pair<StringRef, StringRef> ret = s.split(';');
  if (ret.second.empty())
    // The option as typed: an alias's own spelling.
    ErrAlways(ctx) << StringRef(args.getArgString(arg->index), arg->typedSize)
                   << " expects 'old;new' format, but got " << s;
  return ret;
}

// Parse options of the form "old;new[;extra]".
static std::tuple<StringRef, StringRef, StringRef>
getOldNewOptionsExtra(Ctx &ctx, opt::InputArgList &args, unsigned id) {
  auto [oldDir, second] = getOldNewOptions(ctx, args, id);
  auto [newDir, extraDir] = second.split(';');
  return {oldDir, newDir, extraDir};
}

// Checks the parameter of the bti-report and cet-report options.
static bool remapInputs(Ctx &ctx, StringRef line, StringRef location) {
  SmallVector<StringRef, 0> fields;
  line.split(fields, '=');
  if (fields.size() != 2 || fields[1].empty()) {
    ErrAlways(ctx) << location << ": parse error, not 'from-glob=to-file'";
    return true;
  }
  if (!hasWildcard(fields[0]))
    ctx.arg.remapInputs[fields[0]] = fields[1];
  else if (Expected<GlobPattern> pat = GlobPattern::create(fields[0]))
    ctx.arg.remapInputsWildcards.emplace_back(std::move(*pat), fields[1]);
  else {
    ErrAlways(ctx) << location << ": " << pat.takeError() << ": " << fields[0];
    return true;
  }
  return false;
}

// Initializes Config members by the command line options.
static void readConfigs(Ctx &ctx, opt::InputArgList &args) {
  ctx.e.verbose = args.hasArg(OPT_verbose);
  ctx.e.vsDiagnostics = args.hasArg(OPT_visual_studio_diagnostics_format);

  ctx.arg.allowMultipleDefinition =
      hasZOption(args, "muldefs") ||
      args.hasFlag(OPT_allow_multiple_definition,
                   OPT_no_allow_multiple_definition, false);
  ctx.arg.memtagHeap = hasZOption(args, "memtag-heap");
  ctx.arg.memtagStack = hasZOption(args, "memtag-stack");
  ctx.arg.memtagAndroidNote = args.hasArg(OPT_android_memtag_note);
  ctx.arg.fatLTOObjects =
      args.hasFlag(OPT_fat_lto_objects, OPT_no_fat_lto_objects, false);
  ctx.arg.memtagMode = getMemtagMode(ctx, args);
  ctx.arg.auxiliaryList = args::getStrings(args, OPT_auxiliary);
  ctx.arg.armBe8 = args.hasArg(OPT_be8);
  if (opt::Arg *arg = args.getLastArg(
          OPT_Bno_symbolic, OPT_Bsymbolic_non_weak_functions,
          OPT_Bsymbolic_functions, OPT_Bsymbolic_non_weak, OPT_Bsymbolic)) {
    if (arg->id == OPT_Bsymbolic_non_weak_functions)
      ctx.arg.bsymbolic = BsymbolicKind::NonWeakFunctions;
    else if (arg->id == OPT_Bsymbolic_functions)
      ctx.arg.bsymbolic = BsymbolicKind::Functions;
    else if (arg->id == OPT_Bsymbolic_non_weak)
      ctx.arg.bsymbolic = BsymbolicKind::NonWeak;
    else if (arg->id == OPT_Bsymbolic)
      ctx.arg.bsymbolic = BsymbolicKind::All;
  }
  ctx.arg.callGraphProfileSort = CGProfileSortKind(checkValue(
      ctx, args, OPT_call_graph_profile_sort,
      "--call-graph-profile-sort= value", {"none", "hfsort", "cdsort"}, 2));
  parseBPOrdererOptions(ctx, args);
  ctx.arg.checkSections =
      args.hasFlag(OPT_check_sections, OPT_no_check_sections, true);
  ctx.arg.chroot = args.getLastArgValue(OPT_chroot);
  if (auto *arg = args.getLastArg(OPT_compress_debug_sections)) {
    ctx.arg.compressDebugSections =
        getCompressionType(ctx, arg->getValue(), "--compress-debug-sections");
  }
  ctx.arg.cref = args.hasArg(OPT_cref);
  ctx.arg.optimizeBBJumps =
      args.hasFlag(OPT_optimize_bb_jumps, OPT_no_optimize_bb_jumps, false);
  ctx.arg.debugNames = args.hasFlag(OPT_debug_names, OPT_no_debug_names, false);
  ctx.arg.demangle = args.hasFlag(OPT_demangle, OPT_no_demangle, true);
  ctx.arg.dependentLibraries =
      args.hasFlag(OPT_dependent_libraries, OPT_no_dependent_libraries, true);
  auto *arg =
      args.getLastArg(OPT_discard_all, OPT_discard_locals, OPT_discard_none);
  ctx.arg.discard = !arg                            ? DiscardPolicy::Default
                    : arg->id == OPT_discard_all    ? DiscardPolicy::All
                    : arg->id == OPT_discard_locals ? DiscardPolicy::Locals
                                                    : DiscardPolicy::None;
  arg = args.getLastArg(OPT_dynamic_linker, OPT_no_dynamic_linker);
  ctx.arg.dynamicLinker =
      arg && arg->id == OPT_dynamic_linker ? arg->getValue() : "";
  ctx.arg.ehFrameHdr =
      args.hasFlag(OPT_eh_frame_hdr, OPT_no_eh_frame_hdr, false);
  ctx.arg.dtltoDistributor = args.getLastArgValue(OPT_thinlto_distributor_eq);
  ctx.arg.dtltoDistributorArgs =
      args::getStrings(args, OPT_thinlto_distributor_arg);
  ctx.arg.dtltoCompiler = args.getLastArgValue(OPT_thinlto_remote_compiler_eq);
  ctx.arg.dtltoCompilerPrependArgs =
      args::getStrings(args, OPT_thinlto_remote_compiler_prepend_arg);
  ctx.arg.dtltoCompilerArgs =
      args::getStrings(args, OPT_thinlto_remote_compiler_arg);
  ctx.arg.dwoDir = args.getLastArgValue(OPT_plugin_opt_dwo_dir_eq);
  ctx.arg.emitLLVM = args.hasArg(OPT_lto_emit_llvm);
  ctx.arg.emitRelocs = args.hasArg(OPT_emit_relocs);
  ctx.arg.enableNewDtags =
      args.hasFlag(OPT_enable_new_dtags, OPT_disable_new_dtags, true);
  ctx.arg.enableNonContiguousRegions =
      args.hasArg(OPT_enable_non_contiguous_regions);
  ctx.arg.entry = args.getLastArgValue(OPT_entry);

  ctx.e.errorHandlingScript = args.getLastArgValue(OPT_error_handling_script);

  ctx.arg.executeOnly =
      args.hasFlag(OPT_execute_only, OPT_no_execute_only, false);
  ctx.arg.exportDynamic =
      args.hasFlag(OPT_export_dynamic, OPT_no_export_dynamic, false) ||
      args.hasArg(OPT_shared);
  ctx.arg.filterList = args::getStrings(args, OPT_filter);
  ctx.arg.fini = args.getLastArgValue(OPT_fini, "_fini");
  ctx.arg.fixCortexA53Errata843419 =
      args.hasArg(OPT_fix_cortex_a53_843419) && !args.hasArg(OPT_relocatable);
  ctx.arg.cmseImplib = args.hasArg(OPT_cmse_implib);
  ctx.arg.cmseInputLib = args.getLastArgValue(OPT_in_implib);
  ctx.arg.cmseOutputLib = args.getLastArgValue(OPT_out_implib);
  ctx.arg.fixCortexA8 =
      args.hasArg(OPT_fix_cortex_a8) && !args.hasArg(OPT_relocatable);
  ctx.arg.gcSections = args.hasFlag(OPT_gc_sections, OPT_no_gc_sections, false);
  ctx.arg.gnuUnique = args.hasFlag(OPT_gnu_unique, OPT_no_gnu_unique, true);
  ctx.arg.gdbIndex = args.hasFlag(OPT_gdb_index, OPT_no_gdb_index, false);
  arg = args.getLastArg(OPT_icf_none, OPT_icf_safe, OPT_icf_all);
  ctx.arg.icf = !arg || arg->id == OPT_icf_none ? ICFLevel::None
                : arg->id == OPT_icf_safe       ? ICFLevel::Safe
                                                : ICFLevel::All;
  ctx.arg.ignoreDataAddressEquality =
      args.hasArg(OPT_ignore_data_address_equality);
  ctx.arg.ignoreFunctionAddressEquality =
      args.hasArg(OPT_ignore_function_address_equality);
  ctx.arg.init = args.getLastArgValue(OPT_init, "_init");
  ctx.arg.ltoAAPipeline = args.getLastArgValue(OPT_lto_aa_pipeline);
  ctx.arg.ltoCSProfileGenerate = args.hasArg(OPT_lto_cs_profile_generate);
  ctx.arg.ltoCSProfileFile = args.getLastArgValue(OPT_lto_cs_profile_file);
  ctx.arg.ltoPGOWarnMismatch = args.hasFlag(OPT_lto_pgo_warn_mismatch,
                                            OPT_no_lto_pgo_warn_mismatch, true);
  ctx.arg.ltoDebugPassManager = args.hasArg(OPT_lto_debug_pass_manager);
  ctx.arg.ltoEmitAsm = args.hasArg(OPT_lto_emit_asm);
  ctx.arg.ltoNewPmPasses = args.getLastArgValue(OPT_lto_newpm_passes);
  ctx.arg.ltoWholeProgramVisibility =
      args.hasFlag(OPT_lto_whole_program_visibility,
                   OPT_no_lto_whole_program_visibility, false);
  ctx.arg.ltoValidateAllVtablesHaveTypeInfos =
      args.hasFlag(OPT_lto_validate_all_vtables_have_type_infos,
                   OPT_no_lto_validate_all_vtables_have_type_infos, false);
  ctx.arg.ltoo = args::getInteger(args, OPT_lto_O, 2);
  if (ctx.arg.ltoo > 3)
    ErrAlways(ctx) << "invalid optimization level for LTO: " << ctx.arg.ltoo;
  ctx.arg.ltoCgo =
      args::getInteger(args, OPT_lto_CGO, std::clamp<int>(ctx.arg.ltoo, 2, 3));
  if (ctx.arg.ltoCgo > 3)
    ErrAlways(ctx) << "invalid codegen optimization level for LTO: "
                   << ctx.arg.ltoCgo;
  ctx.arg.ltoObjPath = args.getLastArgValue(OPT_lto_obj_path_eq);
  ctx.arg.ltoPartitions = args::getInteger(args, OPT_lto_partitions, 1);
  ctx.arg.ltoPartitionsUseThinLTOCache =
      args.hasFlag(OPT_lto_partitions_use_thinlto_cache,
                   OPT_no_lto_partitions_use_thinlto_cache, false);
  ctx.arg.ltoSampleProfile = args.getLastArgValue(OPT_lto_sample_profile);
  ctx.arg.ltoBBAddrMap =
      args.hasFlag(OPT_lto_basic_block_address_map,
                   OPT_no_lto_basic_block_address_map, false);
  ctx.arg.ltoBasicBlockSections =
      args.getLastArgValue(OPT_lto_basic_block_sections);
  ctx.arg.ltoUniqueBasicBlockSectionNames =
      args.hasFlag(OPT_lto_unique_basic_block_section_names,
                   OPT_no_lto_unique_basic_block_section_names, false);
  ctx.arg.mapFile = args.getLastArgValue(OPT_Map);
  args::getInteger(args, OPT_mips_got_size, 0xfff0);
  ctx.arg.mergeArmExidx =
      args.hasFlag(OPT_merge_exidx_entries, OPT_no_merge_exidx_entries, true);
  ctx.arg.mmapOutputFile =
      args.hasFlag(OPT_mmap_output_file, OPT_no_mmap_output_file, true);
  ctx.arg.nmagic = args.hasFlag(OPT_nmagic, OPT_no_nmagic, false);
  ctx.arg.nostdlib = args.hasArg(OPT_nostdlib);
  StringRef oformat = args.getLastArgValue(OPT_oformat, "elf");
  ctx.arg.oFormatBinary = oformat == "binary";
  if (!ctx.arg.oFormatBinary && !oformat.starts_with("elf"))
    ErrAlways(ctx) << "unknown --oformat value: " << oformat;
  ctx.arg.omagic = args.hasFlag(OPT_omagic, OPT_no_omagic, false);
  ctx.arg.optRemarksFilename = args.getLastArgValue(OPT_opt_remarks_filename);
  ctx.arg.optStatsFilename = args.getLastArgValue(OPT_plugin_opt_stats_file);

  // Parse remarks hotness threshold. Valid value is either integer or 'auto'.
  if (auto *arg = args.getLastArg(OPT_opt_remarks_hotness_threshold)) {
    StringRef v = arg->getValue();
    uint64_t n;
    if (v == "auto")
      ctx.arg.optRemarksHotnessThreshold = std::nullopt;
    else if (to_integer(v, n))
      ctx.arg.optRemarksHotnessThreshold = n;
    else
      ErrAlways(ctx) << arg->getSpelling() << ": invalid argument '"
                     << arg->getValue()
                     << "', only integer or 'auto' is supported";
  }

  ctx.arg.optRemarksPasses = args.getLastArgValue(OPT_opt_remarks_passes);
  ctx.arg.optRemarksWithHotness = args.hasArg(OPT_opt_remarks_with_hotness);
  ctx.arg.optRemarksFormat = args.getLastArgValue(OPT_opt_remarks_format);

  ctx.arg.optimize = args::getInteger(args, OPT_O, 1);
  ctx.arg.orphanHandling = OrphanHandlingPolicy(
      checkValue(ctx, args, OPT_orphan_handling, "--orphan-handling mode",
                 {"place", "warn", "error"}));
  ctx.arg.outputFile = args.getLastArgValue(OPT_o);
  if (auto *arg = args.getLastArg(OPT_package_metadata))
    parsePackageMetadata(ctx, *arg);
  ctx.arg.pie = args.hasFlag(OPT_pie, OPT_no_pie, false);
  ctx.arg.printIcfSections =
      args.hasFlag(OPT_print_icf_sections, OPT_no_print_icf_sections, false);
  if (auto *arg =
          args.getLastArg(OPT_print_gc_sections, OPT_no_print_gc_sections,
                          OPT_print_gc_sections_eq)) {
    if (arg->id == OPT_print_gc_sections)
      ctx.arg.printGcSections = "-";
    else if (arg->id == OPT_print_gc_sections_eq)
      ctx.arg.printGcSections = arg->getValue();
  }
  ctx.arg.printMemoryUsage = args.hasArg(OPT_print_memory_usage);
  ctx.arg.printArchiveStats = args.getLastArgValue(OPT_print_archive_stats);
  ctx.arg.printSymbolOrder = args.getLastArgValue(OPT_print_symbol_order);
  ctx.arg.rejectMismatch = !args.hasArg(OPT_no_warn_mismatch);
  ctx.arg.relax = args.hasFlag(OPT_relax, OPT_no_relax, true);
  ctx.arg.relaxGP = args.hasFlag(OPT_relax_gp, OPT_no_relax_gp, false);
  ctx.arg.rpath = getRpath(args);
  ctx.arg.relocatable = args.hasArg(OPT_relocatable);
  // lld's setConfigs sets this; here the sections of a file are created
  // while later files are resolved (loadFiles), before setConfigs.
  ctx.arg.copyRelocs = (ctx.arg.relocatable || ctx.arg.emitRelocs);
  ctx.arg.resolveGroups =
      !args.hasArg(OPT_relocatable) || args.hasArg(OPT_force_group_allocation);

  if (args.hasArg(OPT_save_temps)) {
    // --save-temps implies saving all temps.
    ctx.arg.saveTempsArgs.insert_range(saveTempsValues);
  } else {
    for (auto *arg : args.filtered(OPT_save_temps_eq)) {
      StringRef s = arg->getValue();
      if (is_contained(saveTempsValues, s))
        ctx.arg.saveTempsArgs.insert(s);
      else
        ErrAlways(ctx) << "unknown --save-temps value: " << s;
    }
  }

  ctx.arg.searchPaths = args::getStrings(args, OPT_library_path);
  ctx.arg.sectionStartMap = getSectionStartMap(ctx, args);
  ctx.arg.shared = args.hasArg(OPT_shared);
  if (args.hasArg(OPT_randomize_section_padding))
    ctx.arg.randomizeSectionPadding =
        args::getInteger(args, OPT_randomize_section_padding, 0);
  ctx.arg.singleRoRx = !args.hasFlag(OPT_rosegment, OPT_no_rosegment, true);
  ctx.arg.singleXoRx = !args.hasFlag(OPT_xosegment, OPT_no_xosegment, false);
  ctx.arg.soName = args.getLastArgValue(OPT_soname);
  StringRef sortSection = args.getLastArgValue(OPT_sort_section);
  ctx.arg.sortSection = sortSection == "alignment"
                            ? SortSectionPolicy::Alignment
                        : sortSection == "name" ? SortSectionPolicy::Name
                                                : SortSectionPolicy::Default;
  if (!sortSection.empty() && ctx.arg.sortSection == SortSectionPolicy::Default)
    ErrAlways(ctx) << "unknown --sort-section rule: " << sortSection;
  ctx.arg.splitStackAdjustSize =
      args::getInteger(args, OPT_split_stack_adjust_size, 16384);
  ctx.arg.zSectionHeader =
      getZFlag(args, "sectionheader", "nosectionheader", true);
  arg = args.getLastArg(OPT_strip_all, OPT_strip_debug);
  ctx.arg.strip = args.hasArg(OPT_relocatable) ? StripPolicy::None
                  : !ctx.arg.zSectionHeader    ? StripPolicy::All
                  : !arg                       ? StripPolicy::None
                  : arg->id == OPT_strip_all   ? StripPolicy::All
                                               : StripPolicy::Debug;
  ctx.arg.sysroot = args.getLastArgValue(OPT_sysroot);
  ctx.arg.target1Rel = args.hasFlag(OPT_target1_rel, OPT_target1_abs, false);
  ctx.arg.target2 = Target2Policy(checkValue(
      ctx, args, OPT_target2, "--target2 option", {"got-rel", "abs", "rel"}));
  ctx.arg.thinLTOCacheDir = args.getLastArgValue(OPT_thinlto_cache_dir);
  ctx.arg.thinLTOCachePolicy = args.getLastArgValue(OPT_thinlto_cache_policy);
  // LLVM parses the policy: an option that loads auld-lto.so.
  if (args.hasArg(OPT_thinlto_cache_policy))
    checkThinLTOCachePolicy(ctx);
  ctx.arg.thinLTOEmitImportsFiles = args.hasArg(OPT_thinlto_emit_imports_files);
  ctx.arg.thinLTOEmitIndexFiles = args.hasArg(OPT_thinlto_emit_index_files) ||
                                  args.hasArg(OPT_thinlto_index_only) ||
                                  args.hasArg(OPT_thinlto_index_only_eq);
  ctx.arg.thinLTOIndexOnly = args.hasArg(OPT_thinlto_index_only) ||
                             args.hasArg(OPT_thinlto_index_only_eq);
  ctx.arg.thinLTOIndexOnlyArg = args.getLastArgValue(OPT_thinlto_index_only_eq);
  ctx.arg.thinLTOObjectSuffixReplace =
      getOldNewOptions(ctx, args, OPT_thinlto_object_suffix_replace_eq);
  std::tie(ctx.arg.thinLTOPrefixReplaceOld, ctx.arg.thinLTOPrefixReplaceNew,
           ctx.arg.thinLTOPrefixReplaceNativeObject) =
      getOldNewOptionsExtra(ctx, args, OPT_thinlto_prefix_replace_eq);
  if (ctx.arg.thinLTOEmitIndexFiles && !ctx.arg.thinLTOIndexOnly) {
    if (args.hasArg(OPT_thinlto_object_suffix_replace_eq))
      ErrAlways(ctx) << "--thinlto-object-suffix-replace is not supported with "
                        "--thinlto-emit-index-files";
    else if (args.hasArg(OPT_thinlto_prefix_replace_eq))
      ErrAlways(ctx) << "--thinlto-prefix-replace is not supported with "
                        "--thinlto-emit-index-files";
  }
  if (!ctx.arg.thinLTOPrefixReplaceNativeObject.empty() &&
      ctx.arg.thinLTOIndexOnlyArg.empty()) {
    ErrAlways(ctx)
        << "--thinlto-prefix-replace=old_dir;new_dir;obj_dir must be used with "
           "--thinlto-index-only=";
  }
  ctx.arg.thinLTOModulesToCompile =
      args::getStrings(args, OPT_thinlto_single_module_eq);
  ctx.arg.timeTraceEnabled =
      args.hasArg(OPT_time_trace_eq) && !ctx.e.disableOutput;
  ctx.arg.timeTraceGranularity =
      args::getInteger(args, OPT_time_trace_granularity, 500);
  ctx.arg.trace = args.hasArg(OPT_trace);
  ctx.arg.undefined = args::getStrings(args, OPT_undefined);
  ctx.arg.undefinedVersion =
      args.hasFlag(OPT_undefined_version, OPT_no_undefined_version, false);
  ctx.arg.unique = args.hasArg(OPT_unique);
  ctx.arg.useAndroidRelrTags = args.hasFlag(
      OPT_use_android_relr_tags, OPT_no_use_android_relr_tags, false);
  ctx.arg.warnBackrefs =
      args.hasFlag(OPT_warn_backrefs, OPT_no_warn_backrefs, false);
  ctx.arg.warnCommon = args.hasFlag(OPT_warn_common, OPT_no_warn_common, false);
  ctx.arg.warnSymbolOrdering =
      args.hasFlag(OPT_warn_symbol_ordering, OPT_no_warn_symbol_ordering, true);
  ctx.arg.whyExtract = args.getLastArgValue(OPT_why_extract);
  for (opt::Arg *arg : args.filtered(OPT_why_live)) {
    StringRef value(arg->getValue());
    if (Expected<GlobPattern> pat = GlobPattern::create(arg->getValue())) {
      ctx.arg.whyLive.emplace_back(std::move(*pat));
    } else {
      ErrAlways(ctx) << arg->getSpelling() << ": " << pat.takeError();
      continue;
    }
  }
  ctx.arg.zCombreloc = getZFlag(args, "combreloc", "nocombreloc", true);
  ctx.arg.zCopyreloc = getZFlag(args, "copyreloc", "nocopyreloc", true);
  ctx.arg.zForceBti = hasZOption(args, "force-bti");
  ctx.arg.zForceIbt = hasZOption(args, "force-ibt");
  ctx.arg.zZicfilp = getZEnum(ctx, args, "zicfilp", ZicfilpPolicy::Implicit,
                              {{"unlabeled", ZicfilpPolicy::Unlabeled},
                               {"func-sig", ZicfilpPolicy::FuncSig},
                               {"never", ZicfilpPolicy::Never},
                               {"implicit", ZicfilpPolicy::Implicit}});
  ctx.arg.zZicfiss = getZEnum(ctx, args, "zicfiss", ZicfissPolicy::Implicit,
                              {{"always", ZicfissPolicy::Always},
                               {"never", ZicfissPolicy::Never},
                               {"implicit", ZicfissPolicy::Implicit}});
  ctx.arg.zGcs = getZEnum(ctx, args, "gcs", GcsPolicy::Implicit,
                          {{"implicit", GcsPolicy::Implicit},
                           {"never", GcsPolicy::Never},
                           {"always", GcsPolicy::Always}});
  ctx.arg.zGlobal = hasZOption(args, "global");
  ctx.arg.zGnustack = getZLast(args, GnuStackKind::NoExec,
                               {{"execstack", GnuStackKind::Exec},
                                {"noexecstack", GnuStackKind::NoExec},
                                {"nognustack", GnuStackKind::None}});
  hasZOption(args, "hazardplt");
  ctx.arg.zIfuncNoplt = hasZOption(args, "ifunc-noplt");
  ctx.arg.zInitfirst = hasZOption(args, "initfirst");
  ctx.arg.zInterpose = hasZOption(args, "interpose");
  ctx.arg.zKeepDataSectionPrefix = getZFlag(
      args, "keep-data-section-prefix", "nokeep-data-section-prefix", false);
  ctx.arg.zKeepTextSectionPrefix = getZFlag(
      args, "keep-text-section-prefix", "nokeep-text-section-prefix", false);
  ctx.arg.zLrodataAfterBss =
      getZFlag(args, "lrodata-after-bss", "nolrodata-after-bss", true);
  ctx.arg.zMarkPlt = getZFlag(args, "mark-plt", "nomark-plt", false);
  ctx.arg.zNoBtCfi = hasZOption(args, "nobtcfi");
  ctx.arg.zNodefaultlib = hasZOption(args, "nodefaultlib");
  ctx.arg.zNodelete = hasZOption(args, "nodelete");
  ctx.arg.zNodlopen = hasZOption(args, "nodlopen");
  ctx.arg.zNow = getZFlag(args, "now", "lazy", false);
  ctx.arg.zOrigin = hasZOption(args, "origin");
  ctx.arg.zPacPlt = getZFlag(args, "pac-plt", "nopac-plt", false);
  ctx.arg.zRelro = getZFlag(args, "relro", "norelro", true);
  ctx.arg.zRetpolineplt = hasZOption(args, "retpolineplt");
  ctx.arg.zRodynamic = hasZOption(args, "rodynamic");
  ctx.arg.zSeparate =
      getZLast(args, SeparateSegmentKind::None,
               {{"noseparate-code", SeparateSegmentKind::None},
                {"separate-code", SeparateSegmentKind::Code},
                {"separate-loadable-segments", SeparateSegmentKind::Loadable}});
  ctx.arg.zShstk = hasZOption(args, "shstk");
  ctx.arg.zStackSize = args::getZOptionValue(args, OPT_z, "stack-size", 0);
  ctx.arg.zStartStopGC =
      getZFlag(args, "start-stop-gc", "nostart-stop-gc", true);
  ctx.arg.zStartStopVisibility =
      getZEnum<uint8_t>(ctx, args, "start-stop-visibility", STV_PROTECTED,
                        {{"default", STV_DEFAULT},
                         {"internal", STV_INTERNAL},
                         {"hidden", STV_HIDDEN},
                         {"protected", STV_PROTECTED}});
  ctx.arg.zText = getZFlag(args, "text", "notext", true);
  ctx.arg.zWxneeded = hasZOption(args, "wxneeded");
  setUnresolvedSymbolPolicy(ctx, args);
  ctx.arg.power10Stubs = args.getLastArgValue(OPT_power10_stubs_eq) != "no";
  ctx.arg.branchToBranch = args.hasFlag(
      OPT_branch_to_branch, OPT_no_branch_to_branch, ctx.arg.optimize >= 2);

  if (opt::Arg *arg = args.getLastArg(OPT_eb, OPT_el)) {
    if (arg->id == OPT_eb)
      ctx.arg.optEB = true;
    else
      ctx.arg.optEL = true;
  }

  for (opt::Arg *arg : args.filtered(OPT_remap_inputs)) {
    StringRef value(arg->getValue());
    remapInputs(ctx, value, arg->getSpelling());
  }
  for (opt::Arg *arg : args.filtered(OPT_remap_inputs_file)) {
    StringRef filename(arg->getValue());
    std::optional<MemoryBufferRef> buffer = readFile(ctx, filename);
    if (!buffer)
      continue;
    // Parse 'from-glob=to-file' lines, ignoring #-led comments.
    size_t lineno = 0;
    for (StringRef line : args::getLines(*buffer))
      if (remapInputs(ctx, line, filename + ":" + std::to_string(++lineno)))
        break;
  }

  for (opt::Arg *arg : args.filtered(OPT_shuffle_sections)) {
    constexpr StringRef errPrefix = "--shuffle-sections=: ";
    std::pair<StringRef, StringRef> kv = StringRef(arg->getValue()).split('=');
    if (kv.first.empty() || kv.second.empty()) {
      ErrAlways(ctx) << errPrefix << "expected <section_glob>=<seed>, but got '"
                     << arg->getValue() << "'";
      continue;
    }
    // Signed so that <section_glob>=-1 is allowed.
    int64_t v;
    if (!to_integer(kv.second, v))
      ErrAlways(ctx) << errPrefix << "expected an integer, but got '"
                     << kv.second << "'";
    else if (Expected<GlobPattern> pat = GlobPattern::create(kv.first))
      ctx.arg.shuffleSections.emplace_back(std::move(*pat), uint32_t(v));
    else
      ErrAlways(ctx) << errPrefix << pat.takeError() << ": " << kv.first;
  }

  if (ctx.arg.zForceBti) {
    ctx.arg.zBtiReport = ReportPolicy::Warning;
    ctx.arg.zBtiReportSource = "-z force-bti";
  }

  if (ctx.arg.zGcs == GcsPolicy::Always) {
    ctx.arg.zGcsReport = ReportPolicy::Warning;
    ctx.arg.zGcsReportSource = "-z gcs";
  }

  auto reports = {
      std::make_pair("bti-report", &ctx.arg.zBtiReport),
      std::make_pair("cet-report", &ctx.arg.zCetReport),
      std::make_pair("execute-only-report", &ctx.arg.zExecuteOnlyReport),
      std::make_pair("gcs-report", &ctx.arg.zGcsReport),
      std::make_pair("gcs-report-dynamic", &ctx.arg.zGcsReportDynamic),
      std::make_pair("pauth-report", &ctx.arg.zPauthReport),
      std::make_pair("zicfilp-unlabeled-report",
                     &ctx.arg.zZicfilpUnlabeledReport),
      std::make_pair("zicfilp-func-sig-report", &ctx.arg.zZicfilpFuncSigReport),
      std::make_pair("zicfiss-report", &ctx.arg.zZicfissReport)};
  bool hasGcsReportDynamic = false;
  for (opt::Arg *arg : args.filtered(OPT_z)) {
    std::pair<StringRef, StringRef> option =
        StringRef(arg->getValue()).split('=');
    for (auto reportArg : reports) {
      if (option.first != reportArg.first)
        continue;
      arg->claimed = true;
      if (option.second == "none")
        *reportArg.second = ReportPolicy::None;
      else if (option.second == "warning")
        *reportArg.second = ReportPolicy::Warning;
      else if (option.second == "error")
        *reportArg.second = ReportPolicy::Error;
      else {
        Err(ctx) << "unknown -z " << reportArg.first << "= value '"
                 << option.second << "'";
        continue;
      }
      hasGcsReportDynamic |= option.first == "gcs-report-dynamic";
      if (option.first == "bti-report")
        ctx.arg.zBtiReportSource = "-z bti-report";
      else if (option.first == "gcs-report")
        ctx.arg.zGcsReportSource = "-z gcs-report";
    }
  }

  if (!hasGcsReportDynamic && ctx.arg.zGcsReport != ReportPolicy::None)
    ctx.arg.zGcsReportDynamic = ReportPolicy::Warning;

  for (opt::Arg *arg : args.filtered(OPT_compress_sections)) {
    SmallVector<StringRef, 0> fields;
    StringRef(arg->getValue()).split(fields, '=');
    if (fields.size() != 2 || fields[1].empty()) {
      ErrAlways(ctx) << arg->getSpelling()
                     << ": parse error, not 'section-glob=[none|zlib|zstd]'";
      continue;
    }
    auto [typeStr, levelStr] = fields[1].split(':');
    auto type = getCompressionType(ctx, typeStr, arg->getSpelling());
    unsigned level = 0;
    if (fields[1].size() != typeStr.size() && !to_integer(levelStr, level)) {
      ErrAlways(ctx)
          << arg->getSpelling()
          << ": expected a non-negative integer compression level, but got '"
          << levelStr << "'";
    }
    if (Expected<GlobPattern> pat = GlobPattern::create(fields[0])) {
      ctx.arg.compressSections.emplace_back(std::move(*pat), type, level);
    } else {
      ErrAlways(ctx) << arg->getSpelling() << ": " << pat.takeError();
      continue;
    }
  }

  for (opt::Arg *arg : args.filtered(OPT_z)) {
    std::pair<StringRef, StringRef> option =
        StringRef(arg->getValue()).split('=');
    if (option.first != "dead-reloc-in-nonalloc")
      continue;
    arg->claimed = true;
    constexpr StringRef errPrefix = "-z dead-reloc-in-nonalloc=: ";
    std::pair<StringRef, StringRef> kv = option.second.split('=');
    if (kv.first.empty() || kv.second.empty()) {
      ErrAlways(ctx) << errPrefix << "expected <section_glob>=<value>";
      continue;
    }
    uint64_t v;
    if (!to_integer(kv.second, v))
      ErrAlways(ctx) << errPrefix
                     << "expected a non-negative integer, but got '"
                     << kv.second << "'";
    else if (Expected<GlobPattern> pat = GlobPattern::create(kv.first))
      ctx.arg.deadRelocInNonAlloc.emplace_back(std::move(*pat), v);
    else
      ErrAlways(ctx) << errPrefix << pat.takeError() << ": " << kv.first;
  }

  // Parse LTO options: LLVM parses them (parseClangOptions), which loads
  // auld-lto.so unless only --plugin-opt=mcpu= is given.
  if (auto *arg = args.getLastArg(OPT_plugin_opt_mcpu_eq))
    ctx.arg.clangOptions.emplace_back("-mcpu=" + std::string(arg->getValue()),
                                      arg->getSpelling());
  for (opt::Arg *arg : args.filtered(OPT_plugin_opt_eq_minus))
    ctx.arg.clangOptions.emplace_back("-" + std::string(arg->getValue()),
                                      arg->getSpelling());
  const bool needsLLVM = args.hasArg(OPT_plugin_opt_eq_minus, OPT_mllvm);
  if (needsLLVM)
    parseClangOptions(ctx);

  for (opt::Arg *arg : args.filtered(OPT_plugin_opt_eq)) {
    // GCC collect2 passes -plugin-opt=path/to/lto-wrapper with an absolute or
    // relative path.
    StringRef v(arg->getValue());
    if (!v.ends_with("lto-wrapper") && !v.ends_with("lto-wrapper.exe"))
      ErrAlways(ctx) << arg->getSpelling() << ": unknown plugin option '"
                     << arg->getValue() << "'";
  }

  ctx.arg.passPlugins = args::getStrings(args, OPT_load_pass_plugins);
  ctx.arg.passPluginArgs = args::getStrings(args, OPT_pass_plugin_arg);

  // Parse -mllvm options.
  for (const auto *arg : args.filtered(OPT_mllvm)) {
    ctx.arg.clangOptions.emplace_back(arg->getValue(), arg->getSpelling());
    ctx.arg.mllvmOpts.emplace_back(arg->getValue());
  }
  if (needsLLVM)
    parseClangOptions(ctx);

  ctx.arg.ltoKind = LtoKindDefault;
  if (auto *arg = args.getLastArg(OPT_lto)) {
    StringRef s = arg->getValue();
    if (s == "thin")
      ctx.arg.ltoKind = LtoKindUnifiedThin;
    else if (s == "full")
      ctx.arg.ltoKind = LtoKindUnifiedRegular;
    else if (s == "default")
      ctx.arg.ltoKind = LtoKindDefault;
    else
      ErrAlways(ctx) << "unknown LTO mode: " << s;
  }

  unsigned threads = 0;
  if (auto *arg = args.getLastArg(OPT_threads)) {
    StringRef v(arg->getValue());
    if (!to_integer(v, threads, 0) || threads == 0)
      ErrAlways(ctx) << arg->getSpelling()
                     << ": expected a positive integer, but got '"
                     << arg->getValue() << "'";
    ctx.arg.thinLTOJobs = v;
  } else {
    unsigned n = hardwareThreadCount();
    if (n > 16) {
      Log(ctx) << "set maximum concurrency to 16, specify --threads= to change";
      n = 16;
    }
    threads = n;
  }
  if (auto *arg = args.getLastArg(OPT_thinlto_jobs_eq))
    ctx.arg.thinLTOJobs = arg->getValue();
  ctx.arg.threadCount = threads ? threads : 1;

  if (ctx.arg.ltoPartitions == 0)
    ErrAlways(ctx) << "--lto-partitions: number of threads must be > 0";
  if (!ctx.arg.thinLTOJobs.empty() && ctx.arg.thinLTOJobs != "all") {
    unsigned n;
    if (!to_integer(ctx.arg.thinLTOJobs, n, 10))
      ErrAlways(ctx) << "--thinlto-jobs: invalid job count: "
                     << ctx.arg.thinLTOJobs;
  }

  if (ctx.arg.splitStackAdjustSize < 0)
    ErrAlways(ctx) << "--split-stack-adjust-size: size must be >= 0";

  // The text segment is traditionally the first segment, whose address equals
  // the base address.
  if (args.hasArg(OPT_Ttext_segment))
    ErrAlways(ctx)
        << "-Ttext-segment is not supported. Use --image-base if you "
           "intend to set the base address";

  // Parse ELF{32,64}{LE,BE} and CPU type.
  if (auto *arg = args.getLastArg(OPT_m)) {
    StringRef s = arg->getValue();
    std::tie(ctx.arg.ekind, ctx.arg.emachine, ctx.arg.osabi) =
        parseEmulation(ctx, s);
    ctx.arg.emulation = s;
  }

  // Parse --hash-style={sysv,gnu,both}.
  if (auto *arg = args.getLastArg(OPT_hash_style)) {
    StringRef s = arg->getValue();
    if (s == "sysv")
      ctx.arg.sysvHash = true;
    else if (s == "gnu")
      ctx.arg.gnuHash = true;
    else if (s == "both")
      ctx.arg.sysvHash = ctx.arg.gnuHash = true;
    else
      ErrAlways(ctx) << "unknown --hash-style: " << s;
  }

  if (args.hasArg(OPT_print_map))
    ctx.arg.mapFile = "-";

  // Page alignment can be disabled by the -n (--nmagic) and -N (--omagic).
  if (ctx.arg.nmagic || ctx.arg.omagic || ctx.arg.relocatable)
    ctx.arg.zRelro = false;

  std::tie(ctx.arg.buildId, ctx.arg.buildIdVector) = getBuildId(ctx, args);

  if (getZFlag(args, "pack-relative-relocs", "nopack-relative-relocs", false)) {
    ctx.arg.relrGlibc = true;
    ctx.arg.relrPackDynRelocs = true;
  } else {
    unsigned i =
        checkValue(ctx, args, OPT_pack_dyn_relocs, "--pack-dyn-relocs format",
                   {"none", "android", "relr", "android+relr"});
    ctx.arg.androidPackDynRelocs = i & 1;
    ctx.arg.relrPackDynRelocs = i & 2;
  }

  if (auto *arg = args.getLastArg(OPT_symbol_ordering_file)) {
    if (args.hasArg(OPT_call_graph_ordering_file))
      ErrAlways(ctx) << "--symbol-ordering-file and --call-graph-order-file "
                        "may not be used together";
    if (auto buffer = readFile(ctx, arg->getValue()))
      ctx.arg.symbolOrderingFile = getSymbolOrderingFile(ctx, *buffer);
  }

  ctx.arg.versionDefinitions.push_back(
      {"local", (uint16_t)VER_NDX_LOCAL, {}, {}});
  ctx.arg.versionDefinitions.push_back(
      {"global", (uint16_t)VER_NDX_GLOBAL, {}, {}});

  // If --retain-symbol-file is used, we'll keep only the symbols listed in
  // the file and discard all others.
  if (auto *arg = args.getLastArg(OPT_retain_symbols_file)) {
    ctx.arg.retainSymbols.emplace();
    if (std::optional<MemoryBufferRef> buffer = readFile(ctx, arg->getValue()))
      for (StringRef s : args::getLines(*buffer))
        ctx.arg.retainSymbols->insert(s);
  }

  for (opt::Arg *arg : args.filtered(OPT_warn_backrefs_exclude)) {
    StringRef pattern(arg->getValue());
    if (Expected<GlobPattern> pat = GlobPattern::create(pattern))
      ctx.arg.warnBackrefsExclude.push_back(std::move(*pat));
    else
      ErrAlways(ctx) << arg->getSpelling() << ": " << pat.takeError() << ": "
                     << pattern;
  }

  // For -no-pie and -pie, --export-dynamic-symbol specifies defined symbols
  // which should be exported.
  for (auto *arg : args.filtered(OPT_export_dynamic_symbol))
    ctx.arg.dynamicList.push_back(
        {arg->getValue(), /*isExternCpp=*/false,
         /*hasWildcard=*/hasWildcard(arg->getValue())});

  // --export-dynamic-symbol-list specifies a list of --export-dynamic-symbol
  // patterns.
  ctx.arg.symbolic =
      ctx.arg.bsymbolic == BsymbolicKind::All || args.hasArg(OPT_dynamic_list);
  for (auto *arg : args)
    if (arg->id == OPT_dynamic_list ||
        arg->id == OPT_export_dynamic_symbol_list)
      if (std::optional<MemoryBufferRef> b = readFile(ctx, arg->getValue()))
        readDynamicList(ctx, *b);

  for (auto *arg : args.filtered(OPT_version_script))
    if (std::optional<std::string> path = searchScript(ctx, arg->getValue())) {
      if (std::optional<MemoryBufferRef> buffer =
              readFile(ctx, ctx.saver.save(*path)))
        readVersionScript(ctx, *buffer);
    } else {
      ErrAlways(ctx) << "cannot find version script " << arg->getValue();
    }
}

// Some Config members do not directly correspond to any particular command line
// options, but computed based on other Config values.
static void setConfigs(Ctx &ctx, opt::InputArgList &args) {
  ELFKind k = ctx.arg.ekind;
  uint16_t m = ctx.arg.emachine;

  ctx.arg.is64 = (k == ELF64LEKind || k == ELF64BEKind);
  ctx.arg.isLE = (k == ELF32LEKind || k == ELF64LEKind);
  ctx.arg.isPic = ctx.arg.pie || ctx.arg.shared;
  ctx.arg.picThunk = args.hasArg(OPT_pic_veneer) || ctx.arg.isPic;
  ctx.arg.wordsize = ctx.arg.is64 ? 8 : 4;

  // ELF defines two different ways to store relocation addends as shown below:
  // Rel: Addends are stored to the location where relocations are applied.
  // The psABI specifies the default relocation entry format.
  ctx.arg.isRela = getZFlag(
      args, "rela", "rel",
      is_contained({EM_AARCH64, EM_AMDGPU, EM_HEXAGON, EM_LOONGARCH, EM_PPC,
                    EM_PPC64, EM_RISCV, EM_S390, EM_SPARCV9, EM_X86_64},
                   unsigned(ctx.arg.emachine)));

  // If the output uses REL relocations we must store the dynamic relocation
  // addends to the output sections.
  ctx.arg.writeAddends = args.hasFlag(OPT_apply_dynamic_relocs,
                                      OPT_no_apply_dynamic_relocs, false) ||
                         !ctx.arg.isRela;
  ctx.arg.tocOptimize =
      args.hasFlag(OPT_toc_optimize, OPT_no_toc_optimize, m == EM_PPC64);
  ctx.arg.pcRelOptimize =
      args.hasFlag(OPT_pcrel_optimize, OPT_no_pcrel_optimize, m == EM_PPC64);

  if (!args.hasArg(OPT_hash_style)) {
    if (ctx.arg.emachine == EM_MIPS)
      ctx.arg.sysvHash = true;
    else
      ctx.arg.sysvHash = ctx.arg.gnuHash = true;
  }

  // Set default entry point and output file if not specified by command line or
  // linker scripts.
  ctx.arg.warnMissingEntry =
      (!ctx.arg.entry.empty() || (!ctx.arg.shared && !ctx.arg.relocatable));
  if (ctx.arg.entry.empty() && !ctx.arg.relocatable)
    ctx.arg.entry = ctx.arg.emachine == EM_MIPS ? "__start" : "_start";
  if (ctx.arg.outputFile.empty())
    ctx.arg.outputFile = "a.out";
}

static bool isFormatBinary(Ctx &ctx, StringRef s) {
  if (s == "binary")
    return true;
  if (s == "elf" || s == "default")
    return false;
  ErrAlways(ctx) << "unknown --format value: " << s
                 << " (supported formats: elf, default, binary)";
  return false;
}

//===--- Loading ---===//

// Opens, in parallel, the files the option loop below is going to read.
// readFile then finds them already mapped.
void LinkerDriver::preloadFiles(opt::InputArgList &args) {
  SmallVector<StringRef, 0> paths;
  DenseSet<StringRef> seen;
  auto add = [&](StringRef path) {
    if (!ctx.arg.chroot.empty() && path.starts_with("/"))
      path = ctx.saver.save(ctx.arg.chroot + path);
    if (!ctx.arg.remapInputs.empty() || !ctx.arg.remapInputsWildcards.empty())
      return; // readFile resolves remapped names itself
    if (seen.insert(path).second)
      paths.push_back(path);
  };

  // Replay the state -l lookups depend on.
  std::vector<bool> stack;
  bool savedStatic = ctx.arg.isStatic;
  ctx.arg.isStatic = ctx.arg.relocatable;
  for (auto *arg : args) {
    switch (arg->id) {
    case OPT_library: {
      // searchLibrary without its --time-trace event: addLibrary looks again.
      StringRef name = arg->getValue();
      if (std::optional<std::string> path =
              name.starts_with(":") ? findFromSearchPaths(ctx, name.substr(1))
                                    : searchLibraryBaseName(ctx, name))
        add(ctx.saver.save(*path));
      break;
    }
    case OPT_INPUT:
      add(arg->getValue());
      break;
    case OPT_Bstatic:
    case OPT_omagic:
    case OPT_nmagic:
      ctx.arg.isStatic = true;
      break;
    case OPT_Bdynamic:
      if (!ctx.arg.relocatable)
        ctx.arg.isStatic = false;
      break;
    case OPT_push_state:
      stack.push_back(ctx.arg.isStatic);
      break;
    case OPT_pop_state:
      if (!stack.empty()) {
        ctx.arg.isStatic = stack.back();
        stack.pop_back();
      }
      break;
    }
  }
  ctx.arg.isStatic = savedStatic;

  // Every path is a NUL-terminated argument or saved string.
  std::vector<MappedFile> mapped(paths.size());
  parallelFor(ctx, 0, paths.size(),
              [&](size_t i) { mapped[i] = mapFile(paths[i].data()); });
  for (size_t i = 0; i != paths.size(); ++i)
    ctx.preloaded[paths[i]] = mapped[i];
}

// The number of global symbols in the symbol table of an ELF64LE object
// (twice that of a DSO, whose names also come with a version); 0 if unknown.
static uint64_t countGlobalSymbols(StringRef buf) {
  if (buf.size() < sizeof(Elf_Ehdr) || !buf.starts_with("\177ELF") ||
      buf[EI_CLASS] != ELFCLASS64 || buf[EI_DATA] != ELFDATA2LSB)
    return 0;
  auto *eh = reinterpret_cast<const Elf_Ehdr *>(buf.data());
  uint64_t shoff = eh->e_shoff, num = eh->e_shnum;
  if (eh->e_shentsize != sizeof(Elf_Shdr) || shoff > buf.size() ||
      num > (buf.size() - shoff) / sizeof(Elf_Shdr))
    return 0;
  auto *shdrs = reinterpret_cast<const Elf_Shdr *>(buf.data() + shoff);
  // The symbol table is among the last sections.
  for (uint64_t i = num; i-- != 0;) {
    uint32_t type = shdrs[i].sh_type;
    if (type != SHT_SYMTAB && type != SHT_DYNSYM)
      continue;
    uint64_t n = shdrs[i].sh_size / sizeof(Elf_Sym);
    n -= std::min<uint64_t>(n, shdrs[i].sh_info);
    if (eh->e_type == ET_DYN)
      return type == SHT_DYNSYM ? 2 * n : 0;
    return n;
  }
  return 0;
}

// Sizes the symbol table: the entry counts of the archive symbol tables plus
// the symbol density of a sample of the other files, scaled by their size.
static size_t estimateNumSymbols(ArrayRef<LoadJob> jobs,
                                 ArrayRef<uint32_t> firstOccurrence) {
  uint64_t n = 0, otherBytes = 0;
  SmallVector<StringRef, 0> others;
  for (size_t i = 0; i != jobs.size(); ++i) {
    const LoadJob &job = jobs[i];
    // An archive that is named again has no new names.
    if (firstOccurrence[i] != i)
      continue;
    if (job.kind == LoadJob::Archive && job.numSymbols) {
      n += job.numSymbols;
      continue;
    }
    if (job.kind == LoadJob::Binary || job.kind == LoadJob::Bitcode)
      continue;
    otherBytes += job.mbref.getBufferSize();
    if (job.kind != LoadJob::Archive)
      others.push_back(job.mbref.getBuffer());
  }
  constexpr size_t sampleSize = 64;
  uint64_t sampleSymbols = 0, sampleBytes = 0;
  for (size_t k = 0, e = std::min(others.size(), sampleSize); k != e; ++k) {
    StringRef buf = others[k * others.size() / e];
    sampleSymbols += countGlobalSymbols(buf);
    sampleBytes += buf.size();
  }
  if (sampleBytes)
    n += uint64_t(double(sampleSymbols) * double(otherBytes) /
                  double(sampleBytes));
  return n;
}

// lld's parseFiles loop body, run while later files may still be loading.
void LinkerDriver::parseFile(InputFile *file) {
  // What inferMachineType will decide without -m: the first ELF file's kind.
  if (ctx.arg.ekind == ELFNoneKind && file->ekind != ELFNoneKind) {
    ctx.arg.ekind = file->ekind;
    ctx.arg.emachine = file->emachine;
  }
  // Only files of linkable kinds are initialized; under -m or OUTPUT_FORMAT,
  // elf::parseFile gives an ELF file of another kind lld's error.
  if (ctx.arg.ekind != ELFNoneKind &&
      !isLinkableKind(ctx.arg.ekind, ctx.arg.emachine)) {
    if (file->isElf() &&
        (file->ekind != ctx.arg.ekind || file->emachine != ctx.arg.emachine) &&
        (!ctx.arg.emulation.empty() || !ctx.arg.bfdname.empty()))
      elf::parseFile(ctx, file);
    else
      skippedUnlinkable = true;
    return;
  }
  elf::parseFile(ctx, file);
}

// Creates the files of the queued jobs and loads them on the workers, in
// command-line order, while this thread resolves each file that is ready
// (lld's parseFiles).
void LinkerDriver::loadFiles() {
  filesLoaded = true;
  SmallVector<LoadJob, 0> jobs = std::move(loadJobs);
  loadJobs.clear();

  // A lazy archive that is named again (libgcc.a, an archive that the build
  // system lists per dependent) is loaded once: by job, the job of the same
  // mapped file that comes first, else the job itself.
  std::vector<uint32_t> firstOccurrence(jobs.size());
  {
    DenseMap<const char *, uint32_t> seen;
    for (size_t i = 0; i != jobs.size(); ++i) {
      firstOccurrence[i] = i;
      if (jobs[i].kind == LoadJob::Archive && !jobs[i].inWholeArchive)
        firstOccurrence[i] =
            seen.try_emplace(jobs[i].mbref.getBufferStart(), i).first->second;
    }
  }
  DeferredDiags enumDiags;
  {
    // The files themselves are loaded while they are parsed, below.
    TimeTraceScope timeScope("Parallel load");
    parallelFor(ctx, 0, jobs.size(), [&](size_t i) {
      if (jobs[i].kind == LoadJob::Archive && firstOccurrence[i] == i)
        jobs[i].unreadable =
            !runDeferred(enumDiags, i, [&] { enumerateMembers(ctx, jobs[i]); });
    });
  }

  // The member files of a later occurrence point to those of the first.
  SmallVector<InputFile *, 0> inputs;
  // Sorted, so that an input's job is found by binary search.
  std::vector<uint32_t> firstInput(jobs.size(), UINT32_MAX);
  // An archive that cannot be read ends the link after the diagnostics of
  // the inputs before it.
  for (size_t i = 0; i != jobs.size() && !jobs[i].unreadable; ++i) {
    LoadJob &job = jobs[i];
    const uint32_t first = firstOccurrence[i];
    job.members = jobs[first].members;
    job.memberKinds = jobs[first].memberKinds;
    firstInput[i] = inputs.size();
    createInputFiles(job, inputs);
    // A fat LTO object may become a bitcode file.
    if (first != i && !ctx.arg.fatLTOObjects)
      for (size_t k = 0; k != job.members.size(); ++k)
        if (auto *f = dyn_cast<ObjFile>(inputs[firstInput[i] + k]))
          f->original = cast<ObjFile>(inputs[firstInput[first] + k]);
  }

  // The symbol table is sized once, before the first name is interned.
  ctx.symtab->init(estimateNumSymbols(jobs, firstOccurrence));

  const size_t numInputs = inputs.size();
  DeferredDiags loadDiags;
  enum : uint8_t { Loading, Loaded, Failed };
  std::unique_ptr<std::atomic<uint8_t>[]> state(
      new std::atomic<uint8_t>[numInputs]());
  // The second half of the tasks: the k-th object file that the resolution
  // below parses gets its sections while the resolution goes on. An input
  // gives one object file at most, so the array does not move.
  const size_t firstParsed = ctx.objectFiles.size();
  // The --just-symbols files, which the option loop created.
  const size_t numJustSymbols = files.size();
  ctx.objectFiles.reserve(firstParsed + numJustSymbols + numInputs);
  ObjFile **const parsed = ctx.objectFiles.data() + firstParsed;
  AsyncFor loading(ctx, 2 * numInputs, [&](size_t i) {
    if (i >= numInputs) {
      if (ctx.objectsParsed.waitFor(firstParsed + i - numInputs)) {
        ObjFile *file = parsed[i - numInputs];
        runDeferred(sectionDiags, firstParsed + i - numInputs,
                    [&] { file->initSectionsAndLocalSyms(); });
      }
      return;
    }
    // A copy takes what its original found when it is resolved.
    InputFile *&f = inputs[i];
    bool ok =
        (isa<ObjFile>(f) && cast<ObjFile>(f)->original) ||
        runDeferred(loadDiags, i, [&] {
          loadFile(ctx, f, [&] {
            // The member of the job whose inputs begin at or before i.
            size_t j = std::upper_bound(firstInput.begin(), firstInput.end(),
                                        uint32_t(i)) -
                       firstInput.begin() - 1;
            size_t k = i - firstInput[j];
            return k < jobs[j].members.size() ? jobs[j].members[k].offset : 0;
          });
        });
    state[i].store(ok ? Loaded : Failed, std::memory_order_release);
  });
  // No more sections on the workers: what follows may grow ctx.objectFiles.
  bool loadingFinished = false;
  auto finishLoading = [&] {
    loadingFinished = true;
    ctx.objectsParsed.close();
    loading.join();
    numSectionsInitialized =
        std::min<size_t>(ctx.objectsParsed.get(), firstParsed + numInputs);
  };
  // Adds a loaded input to `files`, unless it is a skipped member. A copy has
  // no diagnostics: loading reports only a Fatal, which ends the link first.
  auto take = [&](InputFile *f) {
    if (f->kind() == InputFile::InternalKind)
      return false;
    if (auto *obj = dyn_cast<ObjFile>(f); obj && obj->original)
      obj->shareLoaded();
    files.push_back(f);
    return true;
  };

  const ELFKind ekind = ctx.arg.ekind;
  const uint16_t emachine = ctx.arg.emachine;
  size_t numResolved = 0, numLateResolved = 0;
  // lld reports what resolution finds after the diagnostics of loading:
  // queue it for link().
  runDeferred(resolveDiags, 0, [&] {
    // Handle --trace-symbol.
    for (StringRef name : traceSymbols)
      ctx.symtab->insert(name)->traced = true;

    ctx.internalFile = createInternalFile(ctx, "<internal>");
    ctx.dummySym = makeSymbol("");
    Undefined(ctx.internalFile, STB_LOCAL, 0, 0).overwrite(*ctx.dummySym);

    // Handle -u/--undefined before input files. If both a.a and b.so define
    // foo, -u foo a.a b.so will extract a.a.
    for (StringRef name : ctx.arg.undefined)
      ctx.symtab->addUnusedUndefined(name)->referenced = true;

    // Add all files to the symbol table, each as soon as it is loaded. This
    // thread loads the file it waits for if no worker has taken it; a task
    // of the second half would wait for this thread.
    TimeTraceScope timeScope("Parse input files");
    for (size_t i = 0; i != numJustSymbols; ++i) {
      if (isLinkableKind(files[i]->ekind, files[i]->emachine))
        cast<ObjFile>(files[i])->internSymbols();
      parseFile(files[i]);
    }
    while (numResolved != numInputs) {
      const size_t i = numResolved;
      uint8_t s;
      while ((s = state[i].load(std::memory_order_acquire)) == Loading)
        if (!loading.help(i + 1))
          cpuRelax();
      // Its diagnostics end the link below.
      if (s == Failed)
        break;
      ++numResolved;
      if (take(inputs[i])) {
        TimeTraceScope timeScope("Parse input files", inputs[i]->getName());
        parseFile(inputs[i]);
      }
    }
    finishLoading();
    while (numLateResolved != lateFiles.size()) {
      InputFile *file = lateFiles[numLateResolved++];
      TimeTraceScope timeScope("Parse input files", file->getName());
      files.push_back(file);
      parseFile(file);
    }
  });
  // After a Fatal in the resolution.
  if (!loadingFinished)
    finishLoading();

  // After a Fatal in the resolution: the files it did not get to.
  for (; numResolved != numInputs && state[numResolved] == Loaded;
       ++numResolved)
    take(inputs[numResolved]);
  for (; numLateResolved != lateFiles.size(); ++numLateResolved)
    files.push_back(lateFiles[numLateResolved]);
  // inferMachineType decides again, and reports.
  ctx.arg.ekind = ekind;
  ctx.arg.emachine = emachine;

  // The diagnostics of loading come out in command-line order, so they do
  // not depend on the thread count.
  ctx.e.replay(loadDiags);
  ctx.e.replay(enumDiags);
}

// Some command line options or some combinations of them are not allowed.
// This function checks for such errors.
void LinkerDriver::createFiles(opt::InputArgList &args) {
  TimeTraceScope timeScope("Load input files");
  Timer t("load");
  ctx.pool.init(ctx.arg.threadCount);
  ctx.e.exitThreads = ctx.pool.threadCount();
  preloadFiles(args);
  for (auto *arg : args.filtered(OPT_trace_symbol))
    traceSymbols.push_back(arg->getValue());

  // For --{push,pop}-state.
  std::vector<std::tuple<bool, bool, bool>> stack;

  // -r implies -Bstatic and has precedence over -Bdynamic.
  ctx.arg.isStatic = ctx.arg.relocatable;

  // Iterate over argv to process input files and positional arguments.
  std::optional<MemoryBufferRef> defaultScript;
  nextGroupId = 0;
  isInGroup = false;
  bool hasInput = false, hasScript = false;
  for (auto *arg : args) {
    switch (arg->id) {
    case OPT_library:
      addLibrary(arg->getValue());
      hasInput = true;
      break;
    case OPT_INPUT:
      addFile(arg->getValue(), /*withLOption=*/false);
      hasInput = true;
      break;
    case OPT_defsym: {
      readDefsym(ctx, MemoryBufferRef(arg->getValue(), "--defsym"));
      break;
    }
    case OPT_script:
    case OPT_default_script:
      if (std::optional<std::string> path =
              searchScript(ctx, arg->getValue())) {
        if (std::optional<MemoryBufferRef> mb =
                readFile(ctx, ctx.saver.save(*path))) {
          if (arg->id == OPT_default_script) {
            defaultScript = mb;
          } else {
            readLinkerScript(ctx, *mb);
            hasScript = true;
          }
        }
        break;
      }
      ErrAlways(ctx) << "cannot find linker script " << arg->getValue();
      break;
    case OPT_as_needed:
      ctx.arg.asNeeded = true;
      break;
    case OPT_format:
      ctx.arg.formatBinary = isFormatBinary(ctx, arg->getValue());
      break;
    case OPT_no_as_needed:
      ctx.arg.asNeeded = false;
      break;
    case OPT_Bstatic:
    case OPT_omagic:
    case OPT_nmagic:
      ctx.arg.isStatic = true;
      break;
    case OPT_Bdynamic:
      if (!ctx.arg.relocatable)
        ctx.arg.isStatic = false;
      break;
    case OPT_whole_archive:
      inWholeArchive = true;
      break;
    case OPT_no_whole_archive:
      inWholeArchive = false;
      break;
    case OPT_just_symbols:
      // Created here and not queued: it precedes every queued input.
      if (std::optional<MemoryBufferRef> mb = readFile(ctx, arg->getValue())) {
        auto *f = make<ObjFile>(ctx, *mb);
        f->justSymbols = true;
        if (f->readKind())
          f->init();
        files.push_back(f);
      }
      break;
    case OPT_in_implib:
      if (ctx.driver.armCmseImpLib)
        ErrAlways(ctx) << "multiple CMSE import libraries not supported";
      else if (std::optional<MemoryBufferRef> mb =
                   readFile(ctx, arg->getValue())) {
        auto *f = make<ObjFile>(ctx, *mb);
        if (f->readKind())
          f->init();
        ctx.driver.armCmseImpLib = f;
      }
      break;
    case OPT_start_group:
      if (isInGroup)
        ErrAlways(ctx) << "nested --start-group";
      isInGroup = true;
      break;
    case OPT_end_group:
      if (!isInGroup)
        ErrAlways(ctx) << "stray --end-group";
      isInGroup = false;
      ++nextGroupId;
      break;
    case OPT_start_lib:
      if (inLib)
        ErrAlways(ctx) << "nested --start-lib";
      if (isInGroup)
        ErrAlways(ctx) << "may not nest --start-lib in --start-group";
      inLib = true;
      isInGroup = true;
      break;
    case OPT_end_lib:
      if (!inLib)
        ErrAlways(ctx) << "stray --end-lib";
      inLib = false;
      isInGroup = false;
      ++nextGroupId;
      break;
    case OPT_push_state:
      stack.emplace_back(ctx.arg.asNeeded, ctx.arg.isStatic, inWholeArchive);
      break;
    case OPT_pop_state:
      if (stack.empty()) {
        ErrAlways(ctx) << "unbalanced --push-state/--pop-state";
        break;
      }
      std::tie(ctx.arg.asNeeded, ctx.arg.isStatic, inWholeArchive) =
          stack.back();
      stack.pop_back();
      break;
    }
  }

  if (defaultScript && !hasScript)
    readLinkerScript(ctx, *defaultScript);
  loadFiles();
  if (files.empty() && !hasInput && errCount(ctx) == 0)
    ErrAlways(ctx) << "no input files";
}

// If -m <machine_type> was not given, infer it from object files.
void LinkerDriver::inferMachineType() {
  if (ctx.arg.ekind == ELFNoneKind) {
    bool inferred = false;
    for (InputFile *f : files) {
      if (f->ekind == ELFNoneKind)
        continue;
      if (!inferred) {
        inferred = true;
        ctx.arg.ekind = f->ekind;
        ctx.arg.emachine = f->emachine;
      }
      ctx.arg.osabi = f->osabi;
      if (f->osabi != ELFOSABI_NONE)
        break;
    }
    if (!inferred) {
      ErrAlways(ctx)
          << "target emulation unknown: -m or at least one .o file required";
      return;
    }
  }
}

// Parse -z max-page-size=<value>. The default value is defined by
// each target.
static uint64_t getMaxPageSize(Ctx &ctx, opt::InputArgList &args) {
  uint64_t val = args::getZOptionValue(args, OPT_z, "max-page-size",
                                       ctx.target->defaultMaxPageSize);
  if (!isPowerOf2_64(val)) {
    ErrAlways(ctx) << "max-page-size: value isn't a power of 2";
    return ctx.target->defaultMaxPageSize;
  }
  if (ctx.arg.nmagic || ctx.arg.omagic) {
    if (val != ctx.target->defaultMaxPageSize)
      Warn(ctx)
          << "-z max-page-size set, but paging disabled by omagic or nmagic";
    return 1;
  }
  return val;
}

// Parse -z common-page-size=<value>. The default value is defined by
// each target.
static uint64_t getCommonPageSize(Ctx &ctx, opt::InputArgList &args) {
  uint64_t val = args::getZOptionValue(args, OPT_z, "common-page-size",
                                       ctx.target->defaultCommonPageSize);
  if (!isPowerOf2_64(val)) {
    ErrAlways(ctx) << "common-page-size: value isn't a power of 2";
    return ctx.target->defaultCommonPageSize;
  }
  if (ctx.arg.nmagic || ctx.arg.omagic) {
    if (val != ctx.target->defaultCommonPageSize)
      Warn(ctx)
          << "-z common-page-size set, but paging disabled by omagic or nmagic";
    return 1;
  }
  // commonPageSize can't be larger than maxPageSize.
  if (val > ctx.arg.maxPageSize)
    val = ctx.arg.maxPageSize;
  return val;
}

// Parses --image-base option.
static std::optional<uint64_t> getImageBase(Ctx &ctx, opt::InputArgList &args) {
  // Because we are using `ctx.arg.maxPageSize` here, this function has to be
  // called after the variable is initialized.
  auto *arg = args.getLastArg(OPT_image_base);
  if (!arg)
    return std::nullopt;

  StringRef s = arg->getValue();
  uint64_t v;
  if (!to_integer(s, v)) {
    ErrAlways(ctx) << "--image-base: number expected, but got " << s;
    return 0;
  }
  if ((v % ctx.arg.maxPageSize) != 0)
    Warn(ctx) << "--image-base: address isn't multiple of page size: " << s;
  return v;
}

// Parses `--exclude-libs=lib,lib,...`.
// The library names may be delimited by commas or colons.
static DenseSet<StringRef> getExcludeLibs(opt::InputArgList &args) {
  DenseSet<StringRef> ret;
  for (auto *arg : args.filtered(OPT_exclude_libs)) {
    StringRef s = arg->getValue();
    for (;;) {
      size_t pos = s.find_first_of(",:");
      if (pos == StringRef::npos)
        break;
      ret.insert(s.substr(0, pos));
      s = s.substr(pos + 1);
    }
    ret.insert(s);
  }
  return ret;
}

// Handles the --exclude-libs option.
static void excludeLibs(Ctx &ctx, opt::InputArgList &args) {
  DenseSet<StringRef> libs = getExcludeLibs(args);
  bool all = libs.contains("ALL");

  auto visit = [&](InputFile *file) {
    if (file->archiveName.empty() ||
        !(all || libs.contains(path::filename(file->archiveName))))
      return;
    ArrayRef<Symbol *> symbols =
        isa<BitcodeFile>(file) ? cast<BitcodeFile>(file)->getSymbols()
                               : cast<ELFFileBase>(file)->getGlobalSymbols();
    for (Symbol *sym : symbols) {
      if (!sym->isUndefined() && sym->file == file) {
        sym->versionId = VER_NDX_LOCAL;
        sym->isExported = false;
      }
    }
  };

  for (ObjFile *file : ctx.objectFiles)
    visit(file);

  for (BitcodeFile *file : ctx.bitcodeFiles)
    visit(file);
}

// Force Sym to be entered in the output.
static void handleUndefined(Ctx &ctx, Symbol *sym, const char *option) {
  // Since a symbol may not be used inside the program, LTO may
  // eliminate it. Mark the symbol as "used" to prevent it.
  sym->isUsedInRegularObj = true;

  if (!sym->isLazy())
    return;
  sym->extract(ctx);
  if (!ctx.arg.whyExtract.empty())
    ctx.whyExtractRecords.push_back({option, sym->file, sym});
}

// As an extension to GNU linkers, lld supports a variant of `-u` which accepts
// wildcard patterns.
static void handleUndefinedGlob(Ctx &ctx, StringRef arg) {
  Expected<GlobPattern> pat = GlobPattern::create(arg);
  if (!pat) {
    ErrAlways(ctx) << "--undefined-glob: " << pat.takeError() << ": " << arg;
    return;
  }

  // Calling sym->extract() in the loop is not safe because it may add new
  // symbols to the symbol table, invalidating the current iterator.
  ArrayRef<Symbol *> syms = ctx.symtab->getSymbols();
  std::vector<uint8_t> matched(syms.size());
  parallelFor(
      ctx, 0, syms.size(),
      [&](size_t i) {
        Symbol *sym = syms[i];
        matched[i] = !sym->isPlaceholder() &&
                     (!sym->isUsedInRegularObj || sym->isLazy()) &&
                     pat->match(sym->getName());
      },
      1024);
  for (size_t i = 0; i != matched.size(); ++i)
    if (matched[i])
      handleUndefined(ctx, ctx.symtab->getSymbols()[i], "--undefined-glob");
}

static void handleLibcall(Ctx &ctx, StringRef name) {
  Symbol *sym = ctx.symtab->find(name);
  if (sym && sym->isLazy() && isa<BitcodeFile>(sym->file)) {
    if (!ctx.arg.whyExtract.empty())
      ctx.whyExtractRecords.push_back({"<libcall>", sym->file, sym});
    sym->extract(ctx);
  }
}

// lld's LTO code runs without bitcode files too and opens what it would
// write: the index file, the resolution file of --save-temps and the native
// object of --lto-obj-path, all empty here.
static void createLtoOutputs(Ctx &ctx) {
  auto create = [&](const std::string &path, const char *verb) {
    int fd = openFile(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC);
    if (fd < 0)
      ErrAlways(ctx) << "cannot " << verb << " " << path << ": "
                     << errnoMessage(errno);
    else
      close(fd);
  };
  if (!ctx.arg.thinLTOIndexOnlyArg.empty())
    create(ctx.arg.thinLTOIndexOnlyArg.str(), "open");
  if (ctx.arg.saveTempsArgs.count("resolution"))
    create(ctx.arg.outputFile.str() + ".resolution.txt", "open");
  if (!ctx.arg.ltoObjPath.empty())
    create(ctx.arg.ltoObjPath.str(), "create");
}

static void ltoValidateAllVtablesHaveTypeInfos(Ctx &ctx,
                                               opt::InputArgList &args) {
  DenseSet<StringRef> typeInfoSymbols;
  SetVector<StringRef> vtableSymbols;
  auto processVtableAndTypeInfoSymbols = [&](StringRef name) {
    if (name.consume_front("_ZTI"))
      typeInfoSymbols.insert(name);
    else if (name.consume_front("_ZTV"))
      vtableSymbols.insert(name);
  };
  auto visit = [&](ELFFileBase *f, ArrayRef<Elf_Sym> syms) {
    StringRef strtab = f->getStringTable();
    for (const Elf_Sym &s : syms) {
      if (s.st_shndx == SHN_UNDEF)
        continue;
      if (s.st_name >= strtab.size())
        Fatal(ctx) << f << ": invalid symbol name offset";
      processVtableAndTypeInfoSymbols(StringRef(strtab.data() + s.st_name));
    }
  };

  // Examine all native symbol tables.
  for (ELFFileBase *f : ctx.objectFiles)
    visit(f, f->getGlobalELFSyms());
  for (SharedFile *f : ctx.sharedFiles)
    visit(f, f->getELFSyms());

  SmallVector<StringRef, 0> vtableSymbolsWithNoRTTI;
  for (StringRef s : vtableSymbols)
    if (!typeInfoSymbols.contains(s))
      vtableSymbolsWithNoRTTI.push_back(s);

  // Remove known safe symbols.
  for (auto *arg : args.filtered(OPT_lto_known_safe_vtables)) {
    StringRef knownSafeName = arg->getValue();
    if (!knownSafeName.consume_front("_ZTV"))
      ErrAlways(ctx)
          << "--lto-known-safe-vtables=: expected symbol to start with _ZTV, "
             "but got "
          << knownSafeName;
    Expected<GlobPattern> pat = GlobPattern::create(knownSafeName);
    if (!pat) {
      ErrAlways(ctx) << "--lto-known-safe-vtables=: " << pat.takeError();
      continue;
    }
    erase_if(vtableSymbolsWithNoRTTI,
             [&](StringRef s) { return pat->match(s); });
  }

  ctx.ltoAllVtablesHaveTypeInfos = vtableSymbolsWithNoRTTI.empty();
  // Check for unmatched RTTI symbols
  for (StringRef s : vtableSymbolsWithNoRTTI) {
    Msg(ctx) << "--lto-validate-all-vtables-have-type-infos: RTTI missing for "
                "vtable "
                "_ZTV"
             << s << ", --lto-whole-program-visibility disabled";
  }
}

// Compiles the bitcode files into native objects (auld-lto.so) and replaces
// the bitcode symbols with theirs.
static void compileBitcodeFiles(Ctx &ctx) {
  TimeTraceScope timeScope("LTO");
  // Without bitcode, nothing loads auld-lto.so.
  if (ctx.bitcodeFiles.empty() && ctx.lazyBitcodeFiles.empty()) {
    createLtoOutputs(ctx);
    return;
  }

  // The library functions that lazy bitcode defines: LTO must not call them.
  SmallVector<StringRef, 0> bitcodeLibFuncs;
  if (!ctx.bitcodeFiles.empty())
    for (StringRef libFunc : getLibFuncSymbols(ctx))
      if (Symbol *sym = ctx.symtab->find(libFunc);
          sym && sym->isLazy() && isa<BitcodeFile>(sym->file))
        bitcodeLibFuncs.push_back(libFunc);

  // Compile bitcode files and replace bitcode symbols.
  ctx.lto = make<BitcodeCompiler>(ctx);
  ctx.lto->setBitcodeLibFuncs(bitcodeLibFuncs);
  for (BitcodeFile *file : ctx.bitcodeFiles)
    ctx.lto->add(*file);
  if (!ctx.bitcodeFiles.empty())
    markBuffersAsDontNeed(ctx);

  for (ObjFile *obj : ctx.lto->compile()) {
    obj->parse(/*ignoreComdats=*/true);

    // AArch64 PAuth: the AUTH GOT entry's key depends on STT_FUNC.
    if (ctx.arg.emachine == EM_AARCH64) {
      StringRef strtab = obj->getStringTable();
      for (const Elf_Sym &elfSym : obj->getGlobalELFSyms()) {
        if (elfSym.st_name >= strtab.size())
          Fatal(ctx) << obj << ": invalid symbol name offset";
        if (Symbol *sym = ctx.symtab->find(strtab.data() + elfSym.st_name))
          if (sym->type == STT_NOTYPE)
            sym->type = elfSym.getType();
      }
    }

    // For defined symbols in non-relocatable output, compute isExported and
    // parse '@'.
    if (!ctx.arg.relocatable)
      for (Symbol *sym : obj->getGlobalSymbols()) {
        if (!sym->isDefined())
          continue;
        if (ctx.arg.exportDynamic && sym->computeBinding(ctx) != STB_LOCAL)
          sym->isExported = true;
        if (sym->hasVersionSuffix)
          sym->parseSymbolVersion(ctx);
      }
    ctx.objectFiles.push_back(obj);
  }
}

static void writeArchiveStats(Ctx &ctx) {
  if (ctx.arg.printArchiveStats.empty())
    return;

  int fd = ctx.openAuxiliaryFile(ctx.arg.printArchiveStats);
  if (fd < 0) {
    ErrAlways(ctx) << "--print-archive-stats=: cannot open "
                   << ctx.arg.printArchiveStats << ": " << errnoMessage(errno);
    return;
  }

  std::string os = "members\textracted\tarchive\n";

  DenseMap<StringRef, unsigned> extracted;
  for (ObjFile *file : ctx.objectFiles)
    if (file->archiveName.size())
      ++extracted[file->archiveName];
  for (BitcodeFile *file : ctx.bitcodeFiles)
    if (file->archiveName.size())
      ++extracted[file->archiveName];
  for (std::pair<StringRef, unsigned> f : ctx.driver.archiveFiles) {
    unsigned &v = extracted[f.first];
    os += std::to_string(f.second) + '\t' + std::to_string(v) + '\t' + f.first +
          '\n';
    // If the archive occurs multiple times, other instances have a count of 0.
    v = 0;
  }
  ctx.writeAuxiliaryFile(fd, os);
}

static void writeWhyExtract(Ctx &ctx) {
  if (ctx.arg.whyExtract.empty())
    return;

  int fd = ctx.openAuxiliaryFile(ctx.arg.whyExtract);
  if (fd < 0) {
    ErrAlways(ctx) << "cannot open --why-extract= file " << ctx.arg.whyExtract
                   << ": " << errnoMessage(errno);
    return;
  }

  std::string os = "reference\textracted\tsymbol\n";
  for (auto &entry : ctx.whyExtractRecords) {
    os += entry.reference;
    os += '\t';
    os += toStr(ctx, entry.file);
    os += '\t';
    os += toStr(ctx, *entry.sym);
    os += '\n';
  }
  ctx.writeAuxiliaryFile(fd, os);
}

// Write the names of input files to a file in Makefile format.
static void writeDependencyFile(Ctx &ctx) {
  int fd = ctx.openAuxiliaryFile(ctx.arg.dependencyFile);
  if (fd < 0) {
    ErrAlways(ctx) << "cannot open " << ctx.arg.dependencyFile << ": "
                   << errnoMessage(errno);
    return;
  }

  std::string os;
  // We use the same escape rules as Clang/GCC which are accepted by Make/Ninja:
  // * A space is escaped by a backslash which itself must be escaped.
  auto printFilename = [&](StringRef filename) {
    std::string nativePath = filename.str();
    path::native(nativePath);
    nativePath = path::remove_dots(nativePath);
    for (unsigned i = 0, e = nativePath.size(); i != e; ++i) {
      if (nativePath[i] == '#') {
        os += '\\';
      } else if (nativePath[i] == ' ') {
        os += '\\';
        unsigned j = i;
        while (j > 0 && nativePath[--j] == '\\')
          os += '\\';
      } else if (nativePath[i] == '$') {
        os += '$';
      }
      os += nativePath[i];
    }
  };

  os += ctx.arg.outputFile;
  os += ":";
  for (const std::string &path : ctx.arg.dependencyFiles) {
    os += " \\\n ";
    printFilename(path);
  }
  os += "\n";

  for (const std::string &path : ctx.arg.dependencyFiles) {
    os += "\n";
    printFilename(path);
    os += ":\n";
  }
  ctx.writeAuxiliaryFile(fd, os);
}

static void reportBackrefs(Ctx &ctx) {
  for (auto &ref : ctx.backwardReferences) {
    const Symbol &sym = *ref.first;
    std::string to = toStr(ctx, ref.second.second);
    // Some libraries have known problems and can cause noise.
    bool exclude = false;
    for (const GlobPattern &pat : ctx.arg.warnBackrefsExclude)
      if (pat.match(to)) {
        exclude = true;
        break;
      }
    if (!exclude)
      Warn(ctx) << "backward reference detected: " << sym.getName() << " in "
                << ref.second.first << " refers to " << to;
  }
}

struct WrappedSymbol {
  Symbol *sym;
  Symbol *real;
  Symbol *wrap;
};

// Handles -wrap option.
static std::vector<WrappedSymbol> addWrappedSymbols(Ctx &ctx,
                                                    opt::InputArgList &args) {
  std::vector<WrappedSymbol> v;
  DenseSet<StringRef> seen;
  auto &ss = ctx.saver;
  for (auto *arg : args.filtered(OPT_wrap)) {
    StringRef name = arg->getValue();
    if (!seen.insert(name).second)
      continue;

    Symbol *sym = ctx.symtab->find(name);
    if (!sym)
      continue;

    Symbol *wrap =
        ctx.symtab->addUnusedUndefined(ss.save("__wrap_" + name), sym->binding);

    // If __real_ is referenced, pull in the symbol if it is lazy. Do this after
    // processing __wrap_ as that may have referenced __real_.
    StringRef realName = ctx.saver.save("__real_" + name);
    if (Symbol *real = ctx.symtab->find(realName)) {
      ctx.symtab->addUnusedUndefined(name, sym->binding);
      // Update sym's binding, which will replace real's later in
      // SymbolTable::wrap.
      sym->binding = real->binding;
    }

    Symbol *real = ctx.symtab->addUnusedUndefined(realName);
    v.push_back({sym, real, wrap});

    // We want to tell LTO not to inline symbols to be overwritten
    // because LTO doesn't know the final symbol contents after renaming.
    real->scriptDefined = true;
    sym->scriptDefined = true;

    // LTO must keep the redirection target of a referenced or defined symbol
    // (foo for __real_foo, __wrap_foo for foo).
    if (real->referenced || real->isDefined())
      sym->referencedAfterWrap = true;
    if (sym->referenced || sym->isDefined())
      wrap->referencedAfterWrap = true;
  }
  return v;
}

static void combineVersionedSymbol(Ctx &ctx, Symbol &sym,
                                   DenseMap<Symbol *, Symbol *> &map) {
  const char *suffix1 = sym.getVersionSuffix();
  if (suffix1[0] != '@' || suffix1[1] == '@')
    return;

  // Check the existing symbol foo.
  Symbol *sym2 = ctx.symtab->find(sym.getName());
  if (!sym2 || !sym2->isDefined())
    return;
  const char *suffix2 = sym2->getVersionSuffix();
  // lld compares to a NUL: with what follows a name in a linker script.
  std::string withTail1, withTail2;
  if (const char *tail = ctx.symtab->getScriptNameTail(sym); *tail)
    suffix1 = (withTail1 = std::string(suffix1) + tail).c_str();
  if (const char *tail = ctx.symtab->getScriptNameTail(*sym2); *tail)
    suffix2 = (withTail2 = std::string(suffix2) + tail).c_str();
  if (suffix2[0] == '@' && suffix2[1] == '@' &&
      strcmp(suffix1 + 1, suffix2 + 2) == 0) {
    // foo@v1 and foo@@v1 should be merged, so redirect foo@v1 to foo@@v1.
    map.try_emplace(&sym, sym2);
    // If both foo@v1 and foo@@v1 are defined and non-weak, report a
    // duplicate definition error.
    if (sym.isDefined()) {
      Defined d{sym.file,  sym.binding, sym.stOther, sym.type,
                sym.value, sym.size,    sym.section};
      sym2->checkDuplicate(ctx, d);
      sym2->resolve(ctx, d);
    } else if (sym.isUndefined()) {
      Undefined u{sym.file, sym.binding, sym.stOther, sym.type,
                  sym.discardedSecIdx};
      u.nonPrevailing = sym.nonPrevailing;
      sym2->resolve(ctx, u);
    } else {
      SharedSymbol ss{*sym.file, sym.binding, sym.stOther,  sym.type,
                      sym.value, sym.size,    sym.alignment};
      ss.dsoProtected = sym.dsoProtected;
      sym2->resolve(ctx, ss);
    }
    // Eliminate foo@v1 from the symbol table.
    sym.symbolKind = Symbol::PlaceholderKind;
    sym.isUsedInRegularObj = false;
  } else if (sym.isDefined()) {
    if (sym2->versionId > VER_NDX_GLOBAL
            ? ctx.arg.versionDefinitions[sym2->versionId].name == suffix1 + 1
            : sym.section == sym2->section && sym.value == sym2->value) {
      // Due to an assembler design flaw, if foo is defined, .symver foo, foo@v1
      // defines both foo and foo@v1.
      map.try_emplace(sym2, &sym);
      sym2->symbolKind = Symbol::PlaceholderKind;
      sym2->isUsedInRegularObj = false;
    }
  }
}

// Do renaming for --wrap and foo@v1 by updating pointers to symbols.
static void redirectSymbols(Ctx &ctx, ArrayRef<WrappedSymbol> wrapped) {
  TimeTraceScope timeScope("Redirect symbols");
  DenseMap<Symbol *, Symbol *> map;
  for (const WrappedSymbol &w : wrapped) {
    map[w.sym] = w.wrap;
    map[w.real] = w.sym;
  }

  if (ctx.arg.versionDefinitions.size() > 2)
    for (Symbol *sym : ctx.symtab->getSymbols())
      if (sym->hasVersionSuffix)
        combineVersionedSymbol(ctx, *sym, map);

  if (map.empty())
    return;

  // Update pointers in input files.
  parallelForEach(ctx, ctx.objectFiles, [&](ObjFile *file) {
    for (Symbol *&sym : file->getMutableGlobalSymbols())
      if (Symbol *s = map.lookup(sym))
        sym = s;
  });

  // Update pointers in the symbol table.
  for (const WrappedSymbol &w : wrapped)
    ctx.symtab->wrap(w.sym, w.real, w.wrap);
}

// To enable CET (x86's hardware-assisted control flow enforcement), each source
// file must be compiled with -fcf-protection.
static void readSecurityNotes(Ctx &ctx) {
  if (ctx.arg.emachine != EM_386 && ctx.arg.emachine != EM_X86_64 &&
      ctx.arg.emachine != EM_AARCH64 && ctx.arg.emachine != EM_RISCV)
    return;

  StringRef referenceFileName;
  if (ctx.arg.emachine == EM_AARCH64) {
    auto it = find_if(ctx.objectFiles, [](const ObjFile *f) {
      return f->aarch64PauthAbiCoreInfo.has_value();
    });
    if (it != ctx.objectFiles.end()) {
      ctx.aarch64PauthAbiCoreInfo = (*it)->aarch64PauthAbiCoreInfo;
      referenceFileName = (*it)->getName();
    }
  }
  bool hasValidPauthAbiCoreInfo =
      ctx.aarch64PauthAbiCoreInfo && ctx.aarch64PauthAbiCoreInfo->isValid();

  auto report = [&](ReportPolicy policy) -> ELFSyncStream {
    return {ctx, toDiagLevel(policy)};
  };
  auto reportMissing = [&](ReportPolicy policy, bool has, ObjFile *f,
                           StringRef option, StringRef property) {
    if (!has && policy != ReportPolicy::None)
      report(policy) << f << ": " << option << ": file does not have "
                     << property << " property";
  };
  if (!ctx.objectFiles.empty())
    ctx.arg.andFeatures = -1;
  else
    ctx.arg.andFeatures = 0;
  for (ObjFile *f : ctx.objectFiles) {
    uint32_t features = f->andFeatures;

    reportMissing(
        ctx.arg.zBtiReport, features & GNU_PROPERTY_AARCH64_FEATURE_1_BTI, f,
        ctx.arg.zBtiReportSource, "GNU_PROPERTY_AARCH64_FEATURE_1_BTI");
    reportMissing(
        ctx.arg.zGcsReport, features & GNU_PROPERTY_AARCH64_FEATURE_1_GCS, f,
        ctx.arg.zGcsReportSource, "GNU_PROPERTY_AARCH64_FEATURE_1_GCS");
    reportMissing(ctx.arg.zCetReport, features & GNU_PROPERTY_X86_FEATURE_1_IBT,
                  f, "-z cet-report", "GNU_PROPERTY_X86_FEATURE_1_IBT");
    reportMissing(ctx.arg.zCetReport,
                  features & GNU_PROPERTY_X86_FEATURE_1_SHSTK, f,
                  "-z cet-report", "GNU_PROPERTY_X86_FEATURE_1_SHSTK");

    if (ctx.arg.emachine == EM_RISCV) {
      reportMissing(ctx.arg.zZicfilpUnlabeledReport,
                    features & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED, f,
                    "-z zicfilp-unlabeled-report",
                    "GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED");
      reportMissing(ctx.arg.zZicfilpFuncSigReport,
                    features & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG, f,
                    "-z zicfilp-func-sig-report",
                    "GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG");

      if ((features & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED) &&
          (features & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG))
        Err(ctx) << f
                 << ": file has conflicting properties: "
                    "GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED and "
                    "GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG";

      reportMissing(ctx.arg.zZicfissReport,
                    features & GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS, f,
                    "-z zicfiss-report", "GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS");

      if (ctx.arg.zZicfilp == ZicfilpPolicy::Unlabeled &&
          (features & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG))
        Warn(ctx) << f
                  << ": -z zicfilp=unlabeled: file has conflicting property: "
                     "GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG";

      if (ctx.arg.zZicfilp == ZicfilpPolicy::FuncSig &&
          (features & GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED))
        Warn(ctx) << f
                  << ": -z zicfilp=func-sig: file has conflicting property: "
                     "GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED";
    }

    if (ctx.arg.zForceBti && !(features & GNU_PROPERTY_AARCH64_FEATURE_1_BTI)) {
      features |= GNU_PROPERTY_AARCH64_FEATURE_1_BTI;
    } else if (ctx.arg.zForceIbt &&
               !(features & GNU_PROPERTY_X86_FEATURE_1_IBT)) {
      if (ctx.arg.zCetReport == ReportPolicy::None)
        Warn(ctx) << f
                  << ": -z force-ibt: file does not have "
                     "GNU_PROPERTY_X86_FEATURE_1_IBT property";
      features |= GNU_PROPERTY_X86_FEATURE_1_IBT;
    }
    if (ctx.arg.zPacPlt && !(hasValidPauthAbiCoreInfo ||
                             (features & GNU_PROPERTY_AARCH64_FEATURE_1_PAC))) {
      Warn(ctx) << f
                << ": -z pac-plt: file does not have "
                   "GNU_PROPERTY_AARCH64_FEATURE_1_PAC property and no valid "
                   "PAuth core info present for this link job";
      features |= GNU_PROPERTY_AARCH64_FEATURE_1_PAC;
    }
    ctx.arg.andFeatures &= features;

    if (!ctx.aarch64PauthAbiCoreInfo)
      continue;

    if (!f->aarch64PauthAbiCoreInfo) {
      report(ctx.arg.zPauthReport)
          << f
          << ": -z pauth-report: file does not have AArch64 "
             "PAuth core info while '"
          << referenceFileName << "' has one";
      continue;
    }

    if (ctx.aarch64PauthAbiCoreInfo != f->aarch64PauthAbiCoreInfo)
      Err(ctx) << "incompatible values of AArch64 PAuth core info found\n"
               << "platform:\n"
               << ">>> " << referenceFileName << ": 0x"
               << utohexstr(ctx.aarch64PauthAbiCoreInfo->platform,
                            /*LowerCase=*/true, /*Width=*/16)
               << "\n>>> " << f << ": 0x"
               << utohexstr(f->aarch64PauthAbiCoreInfo->platform,
                            /*LowerCase=*/true, /*Width=*/16)
               << "\nversion:\n"
               << ">>> " << referenceFileName << ": 0x"
               << utohexstr(ctx.aarch64PauthAbiCoreInfo->version,
                            /*LowerCase=*/true, /*Width=*/16)
               << "\n>>> " << f << ": 0x"
               << utohexstr(f->aarch64PauthAbiCoreInfo->version,
                            /*LowerCase=*/true, /*Width=*/16);
  }

  // Force enable Shadow Stack.
  if (ctx.arg.zShstk)
    ctx.arg.andFeatures |= GNU_PROPERTY_X86_FEATURE_1_SHSTK;

  // Force enable/disable GCS
  if (ctx.arg.zGcs == GcsPolicy::Always)
    ctx.arg.andFeatures |= GNU_PROPERTY_AARCH64_FEATURE_1_GCS;
  else if (ctx.arg.zGcs == GcsPolicy::Never)
    ctx.arg.andFeatures &= ~GNU_PROPERTY_AARCH64_FEATURE_1_GCS;

  if (ctx.arg.emachine == EM_RISCV) {
    // Force enable/disable Zicfilp.
    if (ctx.arg.zZicfilp == ZicfilpPolicy::Unlabeled) {
      ctx.arg.andFeatures |= GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED;
      ctx.arg.andFeatures &= ~GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG;
    } else if (ctx.arg.zZicfilp == ZicfilpPolicy::FuncSig) {
      ctx.arg.andFeatures |= GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG;
      ctx.arg.andFeatures &= ~GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED;
    } else if (ctx.arg.zZicfilp == ZicfilpPolicy::Never)
      ctx.arg.andFeatures &= ~(GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED |
                               GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG);

    // Force enable/disable Zicfiss.
    if (ctx.arg.zZicfiss == ZicfissPolicy::Always)
      ctx.arg.andFeatures |= GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS;
    else if (ctx.arg.zZicfiss == ZicfissPolicy::Never)
      ctx.arg.andFeatures &= ~GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS;
  }

  // If we are utilising GCS at any stage, the sharedFiles should be checked to
  // ensure they also support this feature.
  if (ctx.arg.andFeatures & GNU_PROPERTY_AARCH64_FEATURE_1_GCS)
    for (SharedFile *f : ctx.sharedFiles)
      if (!(f->andFeatures & GNU_PROPERTY_AARCH64_FEATURE_1_GCS))
        report(ctx.arg.zGcsReportDynamic)
            << f
            << ": GCS is required by -z gcs, but this shared library lacks the "
               "necessary property note. The "
            << "dynamic loader might not enable GCS or refuse to load the "
               "program unless all shared library "
            << "dependencies have the GCS marking.";
}

// The one place a link that needs a feature the back end does not have yet
// fails. Each line is a hand-off: the feature's implementer deletes it.
static void checkUnsupported(Ctx &ctx, opt::InputArgList &args) {
  const std::pair<bool, const char *> features[] = {
      // lld dereferences its null MemtagGlobalDescriptors and crashes.
      {hasMemtag(ctx) && !canHaveMemtagGlobals(ctx) && ctx.hasDynsym,
       "-z memtag-mode in a dynamic link without -shared or a dynamic linker"},
  };
  for (auto [used, feature] : features)
    if (used)
      ErrAlways(ctx) << feature << " is not supported yet";
}

// Replace common symbols with regular symbols: each gets a BssSection.
static void replaceCommonSymbols(Ctx &ctx) {
  TimeTraceScope timeScope("Replace common symbols");
  for (ObjFile *file : ctx.objectFiles) {
    if (!file->hasCommonSyms)
      continue;
    for (Symbol *s : file->getGlobalSymbols()) {
      if (!s->isCommon())
        continue;

      auto *bss = make<BssSection>(ctx, "COMMON", s->size, s->alignment);
      bss->file = s->file;
      ctx.leadingSections.push_back(bss);
      Defined(s->file, s->binding, s->stOther, s->type, /*value=*/0, s->size,
              bss)
          .overwrite(*s);
    }
  }
}

// Do actual linking. Note that when this function is called,
// all linker scripts have already been parsed.
void LinkerDriver::link(opt::InputArgList &args) {
  TimeTraceScope timeScope("Link", "LinkerDriver::Link");

  // The files were added to the symbol table while they were loaded
  // (loadFiles). This is where lld does it and reports what it finds.
  ctx.e.replay(resolveDiags);
  if (ctx.driver.armCmseImpLib)
    importCmseSymbols(ctx, *ctx.driver.armCmseImpLib);

  // Machines lld knows and auld does not. An e_machine lld does not know
  // either gets lld's own error in setTarget.
  bool lldTarget =
      is_contained({EM_386, EM_IAMCU, EM_AARCH64, EM_AMDGPU, EM_ARM, EM_AVR,
                    EM_HEXAGON, EM_LOONGARCH, EM_MIPS, EM_MSP430, EM_PPC,
                    EM_PPC64, EM_RISCV, EM_SPARCV9, EM_S390, EM_X86_64},
                   unsigned(ctx.arg.emachine));
  if (!isLinkableKind(ctx.arg.ekind, ctx.arg.emachine) ||
      (lldTarget && ctx.arg.emachine != EM_X86_64 &&
       ctx.arg.emachine != EM_AARCH64 && ctx.arg.emachine != EM_386 &&
       ctx.arg.emachine != EM_IAMCU && ctx.arg.emachine != EM_RISCV &&
       ctx.arg.emachine != EM_ARM && ctx.arg.emachine != EM_PPC &&
       ctx.arg.emachine != EM_PPC64)) {
    // If every input was of another kind, lld's incompatibility errors
    // fail the link as they do in lld.
    if (skippedUnlinkable || !errCount(ctx))
      errorUnsupportedTarget(ctx, !ctx.arg.bfdname.empty() ? ctx.arg.bfdname
                                  : !ctx.arg.emulation.empty()
                                      ? ctx.arg.emulation
                                      : StringRef("the input files"));
    return;
  }

  // Create dynamic sections for dynamic linking and static PIE.
  ctx.hasDynsym = !ctx.sharedFiles.empty() || ctx.arg.isPic;
  ctx.arg.exportDynamic &= ctx.hasDynsym;
  ctx.arg.zDynamicUndefined =
      getZFlag(args, "dynamic-undefined-weak", "nodynamic-undefined-weak",
               ctx.sharedFiles.size() || ctx.arg.shared) &&
      ctx.hasDynsym;

  // If an entry symbol is in a static archive, pull out that file now.
  if (Symbol *sym = ctx.symtab->find(ctx.arg.entry))
    handleUndefined(ctx, sym, "--entry");

  // Handle the `--undefined-glob <pattern>` options.
  {
    TimeTraceScope timeScope("Handle undefined glob");
    for (StringRef pat : args::getStrings(args, OPT_undefined_glob))
      handleUndefinedGlob(ctx, pat);
  }

  ctx.script->addScriptReferencedSymbolsToSymTable();

  // Prevent LTO from removing any definition referenced by -u.
  for (StringRef name : ctx.arg.undefined)
    if (Symbol *sym = ctx.symtab->find(name); sym && sym->isDefined())
      sym->isUsedInRegularObj = true;

  // Mark -init and -fini symbols so that the LTO doesn't eliminate them.
  if (Symbol *sym = ctx.symtab->find(ctx.arg.init); sym && sym->isDefined())
    sym->isUsedInRegularObj = true;
  if (Symbol *sym = ctx.symtab->find(ctx.arg.fini); sym && sym->isDefined())
    sym->isUsedInRegularObj = true;

  // LTO code generation may call runtime library functions: extract the lazy
  // bitcode that defines one now; native definitions wait for LTO's objects.
  if (!ctx.bitcodeFiles.empty())
    for (StringRef s : getRuntimeLibcallSymbols(ctx))
      handleLibcall(ctx, s);

  // Create wrapped symbols for -wrap option.
  std::vector<WrappedSymbol> wrapped = addWrappedSymbols(ctx, args);

  // No more lazy bitcode can be extracted at this point. Do post parse work
  // like checking duplicate symbols.
  {
    TimeTraceScope timeScope("Initialize sections");
    Timer t("initsec");
    // loadFiles has made the sections of the files that the resolution of
    // the command line's files parsed.
    const size_t n = ctx.objectFiles.size();
    parallelFor(ctx, 0, n, [&](size_t i) {
      ObjFile *file = ctx.objectFiles[i];
      if (i >= numSectionsInitialized)
        runDeferred(sectionDiags, i, [&] { file->initSectionsAndLocalSyms(); });
      runDeferred(sectionDiags, n + i, [&] { file->postParse(); });
    });
    ctx.e.replay(sectionDiags);
    for (ObjFile *file : ctx.objectFiles) {
      for (auto &p : file->nonPrevailingSyms)
        ctx.nonPrevailingSyms.push_back(p);
      for (DuplicateSymbol &d : file->duplicates)
        ctx.duplicates.push_back(d);
    }
  }
  for (BitcodeFile *file : ctx.bitcodeFiles)
    file->postParse();

  Timer postTimer("post");
  // Change the symbols in non-prevailing COMDAT groups to Undefined.
  for (auto &it : ctx.nonPrevailingSyms) {
    Symbol &sym = *it.first;
    Undefined(sym.file, sym.binding, sym.stOther, sym.type, it.second)
        .overwrite(sym);
    sym.nonPrevailing = true;
  }
  ctx.nonPrevailingSyms.clear();
  for (const DuplicateSymbol &d : ctx.duplicates)
    reportDuplicate(ctx, *d.sym, d.file, d.section, d.value);
  ctx.duplicates.clear();

  // Return if there were name resolution errors.
  if (errCount(ctx))
    return;

  // We want to declare linker script's symbols early, so that we can version
  // them.
  ctx.script->initEngine();
  ctx.script->declareSymbols();

  // Handle --exclude-libs.
  if (args.hasArg(OPT_exclude_libs))
    excludeLibs(ctx, args);

  // Create elfHeader early. We need a dummy section in
  // addReservedSymbols to mark the created symbols as not absolute.
  ctx.out.elfHeader = make<OutputSection>(ctx, "", 0, SHF_ALLOC);

  // We need to create some reserved symbols such as _end. Create them.
  if (!ctx.arg.relocatable)
    addReservedSymbols(ctx);

  // Apply version scripts.
  if (!ctx.arg.relocatable) {
    TimeTraceScope timeScope("Process symbol versions");
    ctx.symtab->scanVersionScript();
    parseVersionAndComputeIsPreemptible(ctx);
  }

  // Handle --lto-validate-all-vtables-have-type-infos.
  if (ctx.arg.ltoValidateAllVtablesHaveTypeInfos)
    ltoValidateAllVtablesHaveTypeInfos(ctx, args);

  // After LTO, only a few linker-synthesized names join the symbol table.
  const size_t numObjsBeforeLTO = ctx.objectFiles.size();
  const size_t numLateFilesBeforeLTO = lateFiles.size();
  compileBitcodeFiles(ctx);

  // Symbol resolution finished. Report backward reference problems,
  // --print-archive-stats=, and --why-extract=.
  reportBackrefs(ctx);
  writeArchiveStats(ctx);
  writeWhyExtract(ctx);
  if (errCount(ctx))
    return;

  // Bail out if normal linked output is skipped due to LTO: these options
  // ask for the index files, the bitcode, the assembly or some modules only.
  if (ctx.arg.thinLTOIndexOnly || ctx.arg.emitLLVM || ctx.arg.ltoEmitAsm ||
      !ctx.arg.thinLTOModulesToCompile.empty())
    return;

  // The objects of LTO: their sections and the follow-ups of resolution.
  if (ctx.objectFiles.size() != numObjsBeforeLTO) {
    ArrayRef<ObjFile *> newObjectFiles =
        ArrayRef(ctx.objectFiles).slice(numObjsBeforeLTO);
    const size_t n = newObjectFiles.size();
    DeferredDiags diags;
    parallelFor(ctx, 0, n, [&](size_t i) {
      runDeferred(diags, i,
                  [&] { newObjectFiles[i]->initSectionsAndLocalSyms(); });
    });
    parallelFor(ctx, 0, n, [&](size_t i) {
      runDeferred(diags, n + i, [&] { newObjectFiles[i]->postParse(); });
    });
    ctx.e.replay(diags);
    for (ObjFile *file : newObjectFiles)
      for (DuplicateSymbol &d : file->duplicates)
        reportDuplicate(ctx, *d.sym, d.file, d.section, d.value);
  }

  // A dependent library of an LTO object that was not an input before would
  // change the symbol table under LTO's assumptions.
  if (lateFiles.size() != numLateFilesBeforeLTO) {
    DenseSet<StringRef> oldFilenames;
    for (InputFile *f : files)
      oldFilenames.insert(f->getName());
    for (InputFile *f : ArrayRef(lateFiles).slice(numLateFilesBeforeLTO))
      if (!oldFilenames.contains(f->getName()))
        Err(ctx) << "input file '" << f->getName() << "' added after LTO";
  }

  // Handle --exclude-libs again because lto.o may contain symbols that should
  // be excluded (lld repeats it after LTO).
  if (args.hasArg(OPT_exclude_libs))
    excludeLibs(ctx, args);

  // Record [__acle_se_<sym>, <sym>] pairs for later processing.
  processArmCmseSymbols(ctx);

  // Apply symbol renames for --wrap and combine foo@v1 and foo@@v1.
  redirectSymbols(ctx, wrapped);

  // Create a list of files that need to be linked (--dependency-file).
  if (!ctx.arg.dependencyFile.empty())
    writeDependencyFile(ctx);

  // Read .note.gnu.property sections from input object files which
  // contain a hint to tweak linker's and loader's behaviors.
  readSecurityNotes(ctx);

  // The Target instance handles target-specific stuff, such as applying
  // relocations or writing a PLT section.
  setTarget(ctx);

  ctx.arg.eflags = ctx.target->calcEFlags();
  // maxPageSize (sometimes called abi page size) is the maximum page size that
  // the output can be run on.
  ctx.arg.maxPageSize = getMaxPageSize(ctx, args);
  // commonPageSize is the most common page size that the output will be run on.
  ctx.arg.commonPageSize = getCommonPageSize(ctx, args);

  ctx.arg.imageBase = getImageBase(ctx, args);

  // Replace common symbols with regular symbols.
  replaceCommonSymbols(ctx);

  // lld collects the input sections in one list here and drops the debug
  // sections from it; there is no such list.
  {
    TimeTraceScope timeScope("Aggregate sections");
  }
  {
    TimeTraceScope timeScope("Strip sections");
  }

  // The front end is done: what it prints (--trace, --why-extract, archive
  // statistics) is out before a link the back end cannot do yet fails.
  // Only a refusal stops here: lld links on after the errors above.
  uint64_t numErrors = errCount(ctx);
  checkUnsupported(ctx, args);
  if (errCount(ctx) != numErrors)
    return;

  // This adds a .comment section containing a version string.
  createInternalSections(ctx);

  {
    // Split SHF_MERGE and .eh_frame sections into pieces.
    Timer t("split");
    splitSections(ctx);
  }

  // --shuffle-sections and the call graph profile see the sections that die.
  saveInitialSections(ctx, args.hasArg(OPT_call_graph_ordering_file));

  {
    // Garbage collection and removal of shared symbols from unused shared
    // objects.
    Timer t("marklive");
    markLive(ctx);
  }

  if (canHaveMemtagGlobals(ctx))
    createTaggedSymbols(ctx);

  // lld makes the debug indexes with the other synthetic sections, when a
  // dead section is still in its file and its local symbols are defined.
  if (ctx.arg.debugNames)
    ctx.in.debugNames = make<DebugNamesSection>(ctx);
  if (ctx.arg.gdbIndex) {
    ctx.in.gdbIndex = GdbIndexSection::create(ctx);
    eraseDeadShuffleCandidates(ctx);
  }
  dropDeadSections(ctx);

  // -r and --emit-relocs: .symtab keeps the symbols of relocations.
  markUsedSymbols(ctx);

  // Create synthesized sections such as .got and .plt.
  createSyntheticSections(ctx);

  // Some input sections that are used for exception handling need to be moved
  // into synthetic sections. Do that now so that they aren't assigned to
  // output sections in the usual way.
  if (ctx.arg.relocatable) {
    combineEhSections(ctx);
  } else {
    // lld's event: it does not get here with -r.
    TimeTraceScope timeScope("Combine EH sections");
    combineEhSections(ctx);
    if (ctx.arg.emachine == EM_ARM)
      combineARMExidxSections(ctx);
  }

  // Merge .riscv.attributes sections.
  if (ctx.arg.emachine == EM_RISCV)
    mergeRISCVAttributesSections(ctx);

  {
    // Linker scripts control how input sections are assigned to output
    // sections. Input sections that were not handled by scripts are called
    // "orphans", and they are assigned to output sections by the default rule.
    TimeTraceScope timeScope("Assign sections");
    Timer t("assign");
    if (ctx.script->active) {
      Timer t("match");
      ctx.script->processSectionCommands();
    }
    addOrphanSections(ctx);
  }
  if (ctx.arg.emachine == EM_RISCV)
    restoreRISCVAttributesInputs(ctx);

  {
    // Merge the mergeable sections and derive the output section headers.
    TimeTraceScope timeScope("Merge/finalize input sections");
    Timer t("merge");
    finalizeInputSections(ctx);
  }

  // Two input sections with different output sections should not be folded.
  // ICF runs after processSectionCommands() so that we know the output
  // sections.
  if (ctx.arg.icf != ICFLevel::None)
    doIcf(ctx, args::getStrings(args, OPT_keep_unique));

  // Read the callgraph now that we know what was gced or icfed
  if (ctx.arg.callGraphProfileSort != CGProfileSortKind::None) {
    if (auto *arg = args.getLastArg(OPT_call_graph_ordering_file)) {
      if (std::optional<MemoryBufferRef> buffer =
              readFile(ctx, arg->getValue()))
        readCallGraph(ctx, *buffer);
    } else
      readCallGraphsFromObjectFiles(ctx);
  }

  // Write the result to the file.
  writeResult(ctx);
}
