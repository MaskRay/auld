//===- ErrorHandler.cpp - port of lld/Common/ErrorHandler.cpp -------------===//
#include "ErrorHandler.h"
#include "Support/Arena.h"
#include "Support/File.h"
#include "Support/Parallel.h"
#include "Support/Platform.h"
#include <atomic>
#include <regex>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <sched.h>
#include <sys/mman.h>
#endif

using namespace lld;
using namespace lld::elf;

thread_local DeferredDiags *elf::diagSink = nullptr;
thread_local uint64_t elf::diagTask = 0;
thread_local jmp_buf *elf::diagJmp = nullptr;
thread_local uint32_t elf::diagSeq = 0;

#ifdef LLD_ELF_NO_FAST_EXIT
bool elf::fastExit = false;
#else
bool elf::fastExit = true;
#endif

static ErrorHandler *theHandler;

ErrorHandler &elf::errorHandler() { return *theHandler; }
void elf::setErrorHandler(ErrorHandler *e) { theHandler = e; }
void elf::error(StringRef msg) {
  SyncStream(*theHandler, DiagLevel::Err).os = msg.str();
}
void elf::warn(StringRef msg) {
  SyncStream(*theHandler, DiagLevel::Warn).os = msg.str();
}

static StringRef getSeparator(StringRef msg) {
  if (msg.contains('\n'))
    return "\n";
  return "";
}

static void writeAll(int fd, const char *p, size_t n) {
  while (n) {
    ssize_t r = ::write(fd, p, n);
    if (r <= 0) {
      if (r < 0 && errno == EINTR)
        continue;
      return;
    }
    p += r;
    n -= r;
  }
}

void ErrorHandler::flushStreams() {
  std::lock_guard<std::mutex> lock(mu);
  if (!outBuf.empty()) {
    writeAll(1, outBuf.data(), outBuf.size());
    outBuf.clear();
  }
}

void ErrorHandler::outs(StringRef s) {
  if (disableOutput)
    return;
  outBuf.append(s.data(), s.size());
  if (outBuf.size() >= (64 << 10)) {
    writeAll(1, outBuf.data(), outBuf.size());
    outBuf.clear();
  }
}

std::string ErrorHandler::getLocation(StringRef msg) {
  if (!vsDiagnostics)
    return std::string(logName);

  static std::regex regexes[] = {
      std::regex(R"(^undefined (?:\S+ )?symbol:.*\n)"
                 R"(>>> referenced by .+\((\S+):(\d+)\))"),
      std::regex(
          R"(^undefined (?:\S+ )?symbol:.*\n>>> referenced by (\S+):(\d+))"),
      std::regex(R"(^undefined symbol:.*\n>>> referenced by (.*):)"),
      std::regex(
          R"(^duplicate symbol: .*\n>>> defined in (\S+)\n>>> defined in.*)"),
      std::regex(R"(^duplicate symbol: .*\n>>> defined at .+\((\S+):(\d+)\))"),
      std::regex(R"(^duplicate symbol: .*\n>>> defined at (\S+):(\d+))"),
      std::regex(
          R"(.*\n>>> defined in .*\n>>> referenced by .+\((\S+):(\d+)\))"),
      std::regex(R"(.*\n>>> defined in .*\n>>> referenced by (\S+):(\d+))"),
      std::regex(R"((\S+):(\d+): unclosed quote)"),
  };

  std::string str = msg.str();
  for (std::regex &re : regexes) {
    std::smatch m;
    if (!std::regex_search(str, m, re))
      continue;
    if (m.size() == 2)
      return m.str(1);
    return m.str(1) + "(" + m.str(2) + ")";
  }
  return std::string(logName);
}

void ErrorHandler::reportDiagnostic(StringRef location, StringRef diagKind,
                                    StringRef msg) {
  if (disableOutput) {
    sep = getSeparator(msg);
    return;
  }
  std::string buf;
  buf += sep;
  buf += location;
  buf += ": ";
  if (!diagKind.empty()) {
    if (colors) {
      buf += diagKind == "error" ? "\033[0;31m" : "\033[0;35m";
      buf += diagKind;
      buf += ": \033[0m";
    } else {
      buf += diagKind;
      buf += ": ";
    }
  }
  buf += msg;
  buf += '\n';
  if (!outBuf.empty()) {
    writeAll(1, outBuf.data(), outBuf.size());
    outBuf.clear();
  }
  writeAll(2, buf.data(), buf.size());
  sep = getSeparator(msg);
}

void ErrorHandler::log(StringRef msg) {
  if (!verbose || disableOutput)
    return;
  std::lock_guard<std::mutex> lock(mu);
  reportDiagnostic(logName, "", msg);
}

void ErrorHandler::message(StringRef msg) {
  if (disableOutput)
    return;
  std::lock_guard<std::mutex> lock(mu);
  outs(msg);
  outs("\n");
}

void ErrorHandler::warn(StringRef msg) {
  if (fatalWarnings) {
    error(msg);
    return;
  }
  if (suppressWarnings)
    return;
  std::lock_guard<std::mutex> lock(mu);
  reportDiagnostic(getLocation(msg), "warning", msg);
}

void ErrorHandler::error(StringRef msg) {
  // If Visual Studio-style error message mode is enabled,
  // this particular error is printed out as two errors.
  if (vsDiagnostics) {
    static std::regex re(R"(^(duplicate symbol: .*))"
                         R"((\n>>> defined at \S+:\d+.*\n>>>.*))"
                         R"((\n>>> defined at \S+:\d+.*\n>>>.*))");
    std::string str = msg.str();
    std::smatch m;
    if (std::regex_match(str, m, re)) {
      error(m.str(1) + m.str(2));
      error(m.str(1) + m.str(3));
      return;
    }
  }

  bool exit = false;
  {
    std::lock_guard<std::mutex> lock(mu);
    if (errorLimit == 0 || errorCount < errorLimit) {
      reportDiagnostic(getLocation(msg), "error", msg);
    } else if (errorCount == errorLimit) {
      reportDiagnostic(logName, "error", errorLimitExceededMsg);
      exit = exitEarly;
    }
    ++errorCount;
  }
  if (exit)
    exitLld(1);
}

#ifndef _WIN32
extern char **environ;

int elf::executeAndWait(StringRef program, ArrayRef<StringRef> args) {
  std::vector<std::string> strs;
  for (StringRef a : args)
    strs.push_back(a.str());
  std::vector<char *> argv;
  for (std::string &s : strs)
    argv.push_back(s.data());
  argv.push_back(nullptr);
  pid_t pid;
  if (posix_spawn(&pid, program.str().c_str(), nullptr, nullptr, argv.data(),
                  environ) != 0)
    return -1;
  int status;
  while (waitpid(pid, &status, 0) < 0)
    if (errno != EINTR)
      return -1;
  if (WIFEXITED(status)) {
    int code = WEXITSTATUS(status);
    return code == 127 || code == 126 ? -1 : code;
  }
  return -2;
}
#endif

void ErrorHandler::error(StringRef msg, ErrorTag tag,
                         ArrayRef<StringRef> args) {
  if (errorHandlingScript.empty() || disableOutput) {
    error(msg);
    return;
  }
  SmallVector<StringRef, 4> scriptArgs;
  scriptArgs.push_back(errorHandlingScript);
  switch (tag) {
  case ErrorTag::LibNotFound:
    scriptArgs.push_back("missing-lib");
    break;
  case ErrorTag::SymbolNotFound:
    scriptArgs.push_back("undefined-symbol");
    break;
  }
  scriptArgs.insert(scriptArgs.end(), args.begin(), args.end());
  flushStreams();
  int res = executeAndWait(errorHandlingScript, scriptArgs);
  if (res == 0)
    return error(msg);

  // Temporarily disable error limit to make sure the two calls to error(...)
  // only count as one.
  uint64_t currentErrorLimit = errorLimit;
  errorLimit = 0;
  error(msg);
  errorLimit = currentErrorLimit;
  --errorCount;

  switch (res) {
  case -1:
    error("error handling script '" + errorHandlingScript +
          "' failed to execute");
    break;
  case -2:
    error("error handling script '" + errorHandlingScript +
          "' crashed or timeout");
    break;
  default:
    error("error handling script '" + errorHandlingScript +
          "' exited with code " + std::to_string(res));
  }
}

void ErrorHandler::fatal(StringRef msg) {
  error(msg);
  exitLld(1);
}

void ErrorHandler::report(DiagLevel level, StringRef msg) {
  switch (level) {
  case DiagLevel::None:
    break;
  case DiagLevel::Log:
    log(msg);
    break;
  case DiagLevel::Msg:
    message(msg);
    break;
  case DiagLevel::Warn:
    warn(msg);
    break;
  case DiagLevel::Err:
    error(msg);
    break;
  case DiagLevel::Fatal:
    fatal(msg);
    break;
  case DiagLevel::LLVMWarn:
  case DiagLevel::LLVMErr:
    llvmDiagnostic(level == DiagLevel::LLVMErr, msg);
    break;
  }
}

void ErrorHandler::llvmDiagnostic(bool isError, StringRef msg) {
  std::lock_guard<std::mutex> lock(mu);
  // WithColor colors only a terminal, and only if lld's stream has colors.
  const bool color = colors && isatty(2);
  std::string buf;
  while (!msg.empty()) {
    auto [line, rest] = msg.split('\n');
    if (color)
      buf += isError ? "\033[0;1;31m" : "\033[0;1;35m";
    buf += isError ? "error: " : "warning: ";
    if (color)
      buf += "\033[0m";
    buf += line;
    buf += '\n';
    msg = rest;
  }
  if (!outBuf.empty()) {
    writeAll(1, outBuf.data(), outBuf.size());
    outBuf.clear();
  }
  writeAll(2, buf.data(), buf.size());
}

void ErrorHandler::replay(DeferredDiags &d, uint64_t lo, uint64_t hi) {
  // One task's entries come from one thread, in order.
  std::stable_sort(
      d.diags.begin(), d.diags.end(),
      [](const auto &a, const auto &b) { return a.task < b.task; });
  auto in = [&](const DeferredDiags::Diag &x) {
    return lo <= x.task && x.task < hi;
  };
  std::vector<DeferredDiags::Diag> v;
  for (DeferredDiags::Diag &x : d.diags)
    if (in(x))
      v.push_back(std::move(x));
  std::erase_if(d.diags, in);
  for (const DeferredDiags::Diag &x : v) {
    if (x.once)
      warnOnce(*x.once);
    else
      report(x.level, x.msg);
  }
}

static void defer(DeferredDiags &d, DiagLevel level, OnceDiags *once,
                  std::string msg) {
  std::lock_guard<std::mutex> lock(d.mu);
  d.diags.push_back(
      {diagTask, threadIndex, diagSeq++, level, once, std::move(msg)});
}

void elf::takeOwnDiags(uint32_t seq, DeferredDiags &to, uint64_t task) {
  DeferredDiags &from = *diagSink;
  std::vector<DeferredDiags::Diag> v;
  {
    std::lock_guard<std::mutex> lock(from.mu);
    auto own = [&](const DeferredDiags::Diag &x) {
      return x.thread == threadIndex && x.seq >= seq;
    };
    for (DeferredDiags::Diag &x : from.diags)
      if (own(x))
        v.push_back(std::move(x));
    std::erase_if(from.diags, own);
  }
  std::lock_guard<std::mutex> lock(to.mu);
  for (DeferredDiags::Diag &x : v) {
    x.task = task;
    to.diags.push_back(std::move(x));
  }
}

void ErrorHandler::warnOnce(OnceDiags &o) {
  if (o.warnings.empty())
    return;
  if (DeferredDiags *d = diagSink)
    defer(*d, DiagLevel::Warn, &o, {});
  else if (!o.done.exchange(true))
    for (const std::string &w : o.warnings)
      warn(w);
}

SyncStream::~SyncStream() {
  if (level == DiagLevel::None)
    return;
  if (DeferredDiags *d = diagSink) {
    defer(*d, level, nullptr, std::move(os));
    if (level == DiagLevel::Fatal)
      LLD_ELF_LONGJMP(*diagJmp);
    return;
  }
  e.report(level, os);
}

int elf::replacedOutputFd = -1;
std::atomic<const char *> elf::tempOutput;

#ifdef __linux__
static std::atomic<uint32_t> helperReady;

// Unmapping a large address space takes one thread 100 ms (godot-debug: 6.3
// GiB resident). The helper and numDroppers - 1 clones of it drop these chunks.
namespace {
struct DropChunk {
  char *p;
  size_t size;
};
constexpr size_t dropChunkSize = size_t(16) << 20, maxDropChunks = 1 << 16;
constexpr size_t minDropRss = size_t(2) << 30, dropStackSize = 64 << 10;
constexpr unsigned maxDroppers = 16;
DropChunk *dropChunks;
size_t numDropChunks;
std::atomic<size_t> nextDropChunk;
char *dropStacks[maxDroppers];
unsigned numDroppers;
} // namespace

// Splits the mappings of at least dropChunkSize into chunks, if the resident
// set is large. What the helpers still use is smaller: stacks, this list.
static void collectDropChunks(unsigned numThreads) {
  long rssPages = 0;
  if (FILE *f = fopen("/proc/self/statm", "r")) {
    (void)!fscanf(f, "%*d %ld", &rssPages);
    fclose(f);
  }
  FILE *f = size_t(rssPages) * sysconf(_SC_PAGESIZE) >= minDropRss
                ? fopen("/proc/self/maps", "r")
                : nullptr;
  if (!f)
    return;
  dropChunks =
      static_cast<DropChunk *>(mmapAnon(maxDropChunks * sizeof(DropChunk)));
  char line[256];
  bool lineStart = true;
  while (dropChunks && fgets(line, sizeof(line), f)) {
    uintptr_t begin, end;
    char perms[5], path = 0;
    bool wasStart = lineStart;
    lineStart = strchr(line, '\n');
    if (!wasStart || sscanf(line, "%lx-%lx %4s %*s %*s %*s %c", &begin, &end,
                            perms, &path) < 3)
      continue;
    // Not the stack or the heap.
    if (path == '[' || perms[2] == 'x')
      continue;
    char *p = reinterpret_cast<char *>(begin),
         *e = reinterpret_cast<char *>(end);
    // The list itself can be part of a mapping: its chunk stays.
    char *list = reinterpret_cast<char *>(dropChunks);
    for (; size_t(e - p) >= dropChunkSize && numDropChunks != maxDropChunks;
         p += dropChunkSize) {
      size_t n = size_t(e - p) < 2 * dropChunkSize ? e - p : dropChunkSize;
      if (list + maxDropChunks * sizeof(DropChunk) <= p || p + n <= list)
        dropChunks[numDropChunks++] = {p, n};
    }
  }
  fclose(f);
  numDroppers = numDropChunks ? std::min(numThreads, maxDroppers) : 0;
  for (unsigned i = 1; i < numDroppers; ++i)
    if (!(dropStacks[i] = static_cast<char *>(mmapAnon(dropStackSize))))
      numDroppers = i;
}

static int dropMappings(void *) {
  for (size_t i; (i = nextDropChunk.fetch_add(1, std::memory_order_relaxed)) <
                 numDropChunks;)
    madvise(dropChunks[i].p, dropChunks[i].size, MADV_DONTNEED);
  _exit(0);
}

// The helper shares the address space, so the kernel frees it when the helper
// exits, which is after the linker's own exit status has reached its parent.
static int exitHelper(void *arg) {
  // Drop the copies of stdout/stderr and of the pipe's write end, so that
  // their readers see EOF when the linker itself exits. The replaced output
  // stays open: closing the last descriptor frees its pages, here.
  int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  int lo = std::min(fd, replacedOutputFd), hi = std::max(fd, replacedOutputFd);
  if (lo > 0)
    close_range(0, lo - 1, 0);
  if (hi > lo + 1)
    close_range(lo + 1, hi - 1, 0);
  close_range(hi + 1, ~0U, 0);
  helperReady.store(1, std::memory_order_release);
  wakeAllOnAddress(helperReady);
  char c;
  while (read(fd, &c, 1) < 0 && errno == EINTR) {
  }
  for (unsigned i = 1; i < numDroppers; ++i)
    clone(dropMappings, dropStacks[i] + dropStackSize, CLONE_VM, nullptr);
  dropMappings(nullptr);
  return 0;
}

static void startExitHelper() {
  int fds[2];
  const size_t stackSize = 64 << 10;
  if (pipe(fds) == 0) {
    collectDropChunks(theHandler ? theHandler->exitThreads : 1);
    char *stack = static_cast<char *>(mmapAnon(stackSize));
    // Wait until the helper holds none of the linker's pipes.
    if (stack && clone(exitHelper, stack + stackSize, CLONE_VM,
                       reinterpret_cast<void *>(intptr_t(fds[0]))) > 0)
      while (!helperReady.load(std::memory_order_acquire))
        waitOnAddress(helperReady, 0);
  }
}
#endif

std::atomic<void (*)()> elf::exitHook;

void elf::exitLld(int val) {
  if (const char *path = tempOutput.exchange(nullptr))
    fs::remove(path);
  if (void (*hook)() = exitHook.load(std::memory_order_acquire))
    hook();
  if (theHandler)
    theHandler->flushStreams();
#ifdef __linux__
  if (fastExit && !getenv("LLD_NO_FAST_EXIT"))
    startExitHelper();
#endif
#ifdef _WIN32
  // sys::Process::ExitNoCleanup.
  TerminateProcess(GetCurrentProcess(), val);
#endif
  _exit(val);
}
