//===- main.cpp - entry point (lld/tools/lld + DriverDispatcher) ----------===//

#include "Driver.h"
#include "ErrorHandler.h"
#include "Option.h"
#include "Support/Platform.h"
#include "Support/Timer.h"
#ifdef _WIN32
#include <fcntl.h>
#else
#include <dlfcn.h>
#include <execinfo.h>
#include <unistd.h>
#endif

using namespace lld;

using namespace lld::elf;

// What lld prints and how it dies when LLVM's signal handlers catch the trap
// of FORCE_LLD_DIAGNOSTICS_CRASH; arguments are escaped on Windows only.
[[noreturn]] static void crashForDiagnostics(int argc, char **argv) {
  std::string s =
      "crashing due to environment variable FORCE_LLD_DIAGNOSTICS_CRASH\n"
      "PLEASE submit a bug report to https://github.com/llvm/llvm-project/"
      "issues/ and include the crash backtrace and instructions to reproduce "
      "the bug.\nStack dump:\n0.\tProgram arguments:";
#ifdef _WIN32
  // The arguments as the C runtime parsed them, escaped; no frames.
  for (int i = 0; i < argc; ++i) {
    s += ' ';
    for (const char *c = argv[i]; *c; s += *c++)
      if (*c == '\\' || *c == '"')
        s += '\\';
  }
  s += "\nException Code: 0xC000001D\n";
#else
  for (int i = 0; i < argc; ++i)
    (s += ' ') += argv[i];
  s += "\nStack dump without symbol names (ensure you have llvm-symbolizer in "
       "your PATH or set the environment var `LLVM_SYMBOLIZER_PATH` to point "
       "to it):\n";
  void *frames[256];
  for (int i = 0, depth = backtrace(frames, 256); i < depth; ++i) {
    Dl_info info;
    const char *name = dladdr(frames[i], &info) ? info.dli_fname : "(error)";
    char buf[64];
    snprintf(buf, sizeof(buf), "%-2d ", i);
    (s += buf) += strrchr(name, '/') ? strrchr(name, '/') + 1 : name;
    snprintf(buf, sizeof(buf), " %#018lx\n", (unsigned long)frames[i]);
    s += buf;
  }
#endif
  (void)!write(2, s.data(), s.size());
#ifdef _WIN32
  // What LLVM's exception filter leaves: the status of an illegal instruction.
  TerminateProcess(GetCurrentProcess(), 0xC000001D);
#endif
  // LLVM_BUILTIN_TRAP: SIGILL on x86, SIGTRAP on AArch64.
  __builtin_trap();
}

int main(int argc, char **argv) {
  if (getenv("FORCE_LLD_DIAGNOSTICS_CRASH"))
    crashForDiagnostics(argc, argv);

#ifdef _WIN32
  // lld's standard output is binary; standard error stays in text mode.
  _setmode(1, _O_BINARY);
  std::vector<const char *> args = getCommandLineArguments();
#else
  std::vector<const char *> args(argv, argv + argc);
#endif

  // auld is the ELF linker under any name; a leading "-flavor <x>" is the
  // generic lld driver's way of saying so and is skipped.
  if (args.size() > 1 && StringRef(args[1]) == "-flavor") {
    if (args.size() <= 2) {
      const char msg[] = "lld: error: missing arg value for '-flavor'\n";
      (void)!write(2, msg, sizeof(msg) - 1);
      return 1;
    }
    args.erase(args.begin() + 1, args.begin() + 3);
  }

  // LLD_IN_TEST makes lld run its driver in "can run again" mode: errors past
  // the error limit do not exit early.
  unsigned inTest = 0;
  if (const char *v = getenv("LLD_IN_TEST"))
    StringRef(v).getAsInteger(10, inTest);

  // DriverDispatcher's isPETarget: without a literal -m it expands response
  // files to look for one, and an expansion error ends the run.
  bool hasM = false;
  for (size_t i = 0; i + 1 < args.size(); ++i)
    hasM |= StringRef(args[i]) == "-m";
  if (!hasM) {
    std::vector<const char *> expanded(args);
    if (!opt::expandResponseFiles(windowsHost ? opt::tokenizeWindowsCommandLine
                                              : opt::tokenizeGNUCommandLine,
                                  expanded))
      return 1;
  }

  bool ok;
  {
    Timer t("total");
    ok = link(args, /*exitEarly=*/inTest == 0, /*disableOutput=*/false);
  }
  exitLld(ok ? 0 : 1);
}
