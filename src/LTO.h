//===- LTO.h - port of lld/ELF/LTO.h ----------------------------*- C++ -*-===//

// LTO runs in auld-lto.so (src/LTOPlugin.h), loaded on first use: a bitcode
// input or an option that LLVM parses.
#ifndef LLD_ELF_LTO_H
#define LLD_ELF_LTO_H

#include "Config.h"

namespace lld::elf {
inline StringRef ltoRef(LtoStr s) { return {s.data, s.size}; }
inline LtoStr ltoStr(StringRef s) { return {s.data(), s.size()}; }
template <class Range> LtoStrList ltoList(const Range &v) {
  LtoStr *p = allocN<LtoStr>(v.size());
  size_t i = 0;
  for (StringRef s : v)
    p[i++] = ltoStr(s);
  return {p, i};
}

// lld's parseClangOption for the options readConfigs queued.
void parseClangOptions(Ctx &);
// lld's parseCachePruningPolicy check of --thinlto-cache-policy.
void checkThinLTOCachePolicy(Ctx &);

// The contents of the .llvm.lto section of a fat LTO object, or empty.
StringRef findFatLTOBitcode(ObjFile &f);

// lld's lto::LTO::getRuntimeLibcallSymbols and getLibFuncSymbols for the
// target of the first bitcode file.
SmallVector<StringRef, 0> getRuntimeLibcallSymbols(Ctx &);
SmallVector<StringRef, 0> getLibFuncSymbols(Ctx &);

void markBuffersAsDontNeed(Ctx &);

// The bitcode file whose COMDAT `signature` prevailed, or null.
const InputFile *findComdatOwner(Ctx &, StringRef signature);

// --time-trace: adds the events of LLVM's profiler in auld-lto.so.
void importLtoTimeTrace(Ctx &);

class BitcodeCompiler {
public:
  BitcodeCompiler(Ctx &ctx);

  void add(BitcodeFile &f);
  SmallVector<ObjFile *, 0> compile();
  void setBitcodeLibFuncs(ArrayRef<StringRef> bitcodeLibFuncs);
  void waitForLTOCleanup();

private:
  Ctx &ctx;
  const LtoPluginApi &api;
  LtoCompiler *compiler;
  DenseSet<StringRef> usedStartStop;
};
} // namespace lld::elf

#endif
