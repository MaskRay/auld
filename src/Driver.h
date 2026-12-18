//===- Driver.h - port of lld/ELF/Driver.h ----------------------*- C++ -*-===//
#ifndef LLD_ELF_DRIVER_H
#define LLD_ELF_DRIVER_H

#include "Config.h"
#include "Option.h"

namespace lld::elf {
// Parses command line options (ELFOptTable::parse).
opt::InputArgList parseArgs(Ctx &ctx, ArrayRef<const char *> argv);

void printHelp(Ctx &ctx);

std::optional<std::string> findFromSearchPaths(Ctx &, StringRef path);
std::optional<std::string> searchScript(Ctx &, StringRef path);
std::optional<std::string> searchLibraryBaseName(Ctx &, StringRef path);
std::optional<std::string> searchLibrary(Ctx &, StringRef path);

std::string getLLDVersion();

// lld/Common/Reproduce.h, for --reproduce.
// Makes a given pathname an absolute path first, and then remove
// beginning /. For example, "../foo.o" is converted to "home/john/foo.o",
// assuming that the current directory is "/home/john/bar".
std::string relativeToRoot(StringRef path);
// Reconstructs command line arguments so that so that you can re-run
// the same command with the same inputs.
std::string createResponseFile(const opt::InputArgList &args);

// lld/Common/Args.h
namespace args {
int64_t getInteger(opt::InputArgList &args, unsigned key, int64_t Default);
int64_t getHex(opt::InputArgList &args, unsigned key, int64_t Default);
SmallVector<StringRef, 0> getStrings(opt::InputArgList &args, int id);
uint64_t getZOptionValue(opt::InputArgList &args, int id, StringRef key,
                         uint64_t Default);
std::vector<StringRef> getLines(MemoryBufferRef mb);
StringRef getFilenameWithoutExe(StringRef path);
} // namespace args

SmallVector<uint8_t, 0> parseHex(StringRef s);
bool isValidCIdentifier(StringRef s);

// The link entry point: returns true if no error was reported.
bool link(ArrayRef<const char *> args, bool exitEarly, bool disableOutput);
} // namespace lld::elf

#endif
