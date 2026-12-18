//===- ErrorHandler.h - port of lld/Common/ErrorHandler --------*- C++ -*-===//
#ifndef LLD_ELF_ERRORHANDLER_H
#define LLD_ELF_ERRORHANDLER_H

#include "Support/ADT.h"
#include <atomic>
#include <csetjmp>
#include <mutex>

namespace lld::elf {
// LLVMWarn and LLVMErr are what llvm::WithColor's default handlers print for a
// library: "warning: msg" on stderr, without the program name, not counted.
enum class DiagLevel { None, Log, Msg, Warn, Err, Fatal, LLVMWarn, LLVMErr };
enum class ErrorTag { LibNotFound, SymbolNotFound };

// Warnings of a lazily built cache: reported by the first user, where "first"
// is in replay order if the users are deferred (ErrorHandler::warnOnce).
struct OnceDiags {
  std::atomic<bool> done{false};
  std::vector<std::string> warnings;
};

// What tasks reported, each entry with its task's key: replay reports them
// by key, as a serial run would, whatever the thread count.
struct DeferredDiags {
  struct Diag {
    uint64_t task;
    // The reporting thread and its diagSeq: see takeOwnDiags.
    unsigned thread;
    uint32_t seq;
    DiagLevel level;
    // If set, the entry stands for warnOnce(*once).
    OnceDiags *once;
    std::string msg;
  };
  std::vector<Diag> diags;
  std::mutex mu;
  bool empty() const { return diags.empty(); }
};

class ErrorHandler {
public:
  uint64_t errorCount = 0;
  uint64_t errorLimit = 20;
  StringRef errorLimitExceededMsg = "too many errors emitted, stopping now";
  StringRef errorHandlingScript;
  StringRef logName = "lld";
  bool exitEarly = true;
  bool fatalWarnings = false;
  bool suppressWarnings = false;
  bool verbose = false;
  bool vsDiagnostics = false;
  bool disableOutput = false;
  // ANSI colors for "error:"/"warning:" (--color-diagnostics).
  bool colors = false;
  // The threads that may unmap the address space after a fast exit.
  unsigned exitThreads = 1;

  void error(StringRef msg);
  void error(StringRef msg, ErrorTag tag, ArrayRef<StringRef> args);
  [[noreturn]] void fatal(StringRef msg);
  void log(StringRef msg);
  void message(StringRef msg);
  void warn(StringRef msg);
  void report(DiagLevel level, StringRef msg);
  // One line per '\n'-separated part of msg (the parts of a joined Error).
  void llvmDiagnostic(bool isError, StringRef msg);

  // Reports the entries of d whose task is in [lo, hi), by task, and removes
  // them; exits at a Fatal entry.
  void replay(DeferredDiags &d, uint64_t lo = 0, uint64_t hi = UINT64_MAX);
  void warnOnce(OnceDiags &o);

  // Buffered stdout. Always flushed before stderr is written and at exit.
  void outs(StringRef s);
  void flushStreams();

private:
  std::string getLocation(StringRef msg);
  void reportDiagnostic(StringRef location, StringRef diagKind, StringRef msg);
  StringRef sep;
  std::string outBuf;
  std::mutex mu;
};

// While set on a thread, diagnostics are kept in diagSink with the key
// diagTask instead of printed, and a Fatal unwinds to the matching
// runDeferred call.
extern thread_local DeferredDiags *diagSink;
extern thread_local uint64_t diagTask;
extern thread_local jmp_buf *diagJmp;
// The number of diagnostics this thread has kept.
extern thread_local uint32_t diagSeq;
// Moves what this thread kept in diagSink after it had kept `seq` to `to`,
// keyed `task`.
void takeOwnDiags(uint32_t seq, DeferredDiags &to, uint64_t task);

// setjmp and longjmp without the signal mask and without unwinding (on
// Windows, a null frame).
#ifdef _WIN32
#define LLD_ELF_SETJMP(b) _setjmp(b, nullptr)
#define LLD_ELF_LONGJMP(b) longjmp(b, 1)
#else
#define LLD_ELF_SETJMP(b) _setjmp(b)
#define LLD_ELF_LONGJMP(b) _longjmp(b, 1)
#endif

// Runs fn with its diagnostics kept in d with the key `task`. A Fatal inside
// fn returns here: false.
template <class F>
inline bool runDeferred(DeferredDiags &d, uint64_t task, F fn) {
  DeferredDiags *savedSink = diagSink;
  uint64_t savedTask = diagTask;
  jmp_buf *savedJmp = diagJmp;
  jmp_buf jb;
  diagSink = &d;
  diagTask = task;
  diagJmp = &jb;
  bool ok = LLD_ELF_SETJMP(jb) == 0;
  if (ok)
    fn();
  diagSink = savedSink;
  diagTask = savedTask;
  diagJmp = savedJmp;
  return ok;
}

class SyncStream {
  ErrorHandler &e;
  DiagLevel level;

public:
  mutable std::string os;
  SyncStream(ErrorHandler &e, DiagLevel level) : e(e), level(level) {}
  SyncStream(SyncStream &&o) : e(o.e), level(o.level), os(std::move(o.os)) {
    o.level = DiagLevel::None;
  }
  ~SyncStream();
  StringRef str() { return os; }
  uint64_t tell() { return os.size(); }
};

inline void writeTo(std::string &os, StringRef v) {
  os.append(v.data(), v.size());
}
inline void writeTo(std::string &os, const char *v) { os += v; }
inline void writeTo(std::string &os, const std::string &v) { os += v; }
inline void writeTo(std::string &os, char v) { os += v; }
inline void writeTo(std::string &os, unsigned char v) { os += char(v); }
inline void writeTo(std::string &os, signed char v) { os += char(v); }
inline void writeTo(std::string &os, bool v) { os += v ? '1' : '0'; }
template <class T>
  requires std::is_integral_v<T>
inline void writeTo(std::string &os, T v) {
  os += std::to_string(v);
}

// lld/Common's global entry points; they act on the handler of the one Ctx.
ErrorHandler &errorHandler();
void setErrorHandler(ErrorHandler *e);
void error(StringRef msg);
void warn(StringRef msg);

// Flushes and terminates. On Linux the address space is left for a
// clone(CLONE_VM) helper to tear down after the exit status is delivered.
[[noreturn]] void exitLld(int val);
// Set by sanitizer builds and LLD_NO_FAST_EXIT to exit the plain way.
extern bool fastExit;
// Called by exitLld before it flushes: auld-lto.so's llvm_shutdown.
extern std::atomic<void (*)()> exitHook;
// The old output file, unlinked and held open, or -1: the exit helper, not
// the linker's own exit, drops the last reference and frees its pages.
extern int replacedOutputFd;
// The temporary output file while it exists: a signal or exitLld removes it,
// as lld discards its output buffer.
extern std::atomic<const char *> tempOutput;

// Like llvm::sys::ExecuteAndWait: the exit code, -1 if the program cannot run,
// -2 if it crashed.
int executeAndWait(StringRef program, ArrayRef<StringRef> args);
} // namespace lld::elf

#endif
