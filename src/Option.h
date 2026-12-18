//===- Option.h - port of the llvm::opt semantics lld observes -*- C++ -*-===//
#ifndef LLD_ELF_OPTION_H
#define LLD_ELF_OPTION_H

#include "Support/ADT.h"
#include "Support/Arena.h"

namespace lld::elf {
namespace opt {
enum ID : unsigned {
  OPT_INVALID = 0,
#define OPTION(ID, KIND, PREFIXES, NAME, ALIAS, ALIASARGS, FLAGS, HELP,        \
               METAVAR)                                                        \
  OPT_##ID,
#include "Options.inc"
#undef OPTION
};

enum OptionClass : uint8_t {
  InputClass,
  UnknownClass,
  FlagClass,
  JoinedClass,
  JoinedOrSeparateClass,
  SeparateClass,
  SeparateOrEqClass,
};
OptionClass getOptionKind(unsigned id);

class InputArgList;

// An option with its value, or an input.
struct Arg {
  // The option, an alias resolved to what it aliases, and the one typed.
  uint16_t id, typedId;
  // The length of the option as typed, at the start of its argument string.
  uint16_t typedSize;
  mutable bool claimed;
  uint32_t index; // of the argument string
  // The spelling of `id`; value is nullptr for a flag.
  StringRef spelling;
  const char *value;
  // The next Arg with the same id.
  Arg *next = nullptr;

  StringRef getSpelling() const { return spelling; }
  const char *getValue() const { return value; }
  // The argument as the user wrote it.
  std::string getAsString(const InputArgList &args) const;
};

class InputArgList {
  std::vector<const char *> argStrings;
  std::vector<Arg *> args;
  // Per option id: its first and last Arg.
  std::vector<Arg *> first, last;
  unsigned numInputArgStrings = 0;

public:
  InputArgList() = default;
  InputArgList(ArrayRef<const char *> a);
  const char *getArgString(unsigned i) const { return argStrings[i]; }
  unsigned getNumInputArgStrings() const { return numInputArgStrings; }
  void append(Arg *a);
  auto begin() const { return args.begin(); }
  auto end() const { return args.end(); }
  size_t size() const { return args.size(); }

  std::vector<Arg *> filtered(unsigned id) const {
    std::vector<Arg *> r;
    for (Arg *a = first[id]; a; a = a->next)
      r.push_back(a);
    return r;
  }
  template <class... Ids> Arg *getLastArg(Ids... ids) const {
    Arg *res = nullptr;
    for (Arg *a : {last[ids]...})
      if (a && (!res || a->index > res->index))
        res = a;
    return res;
  }
  template <class... Ids> bool hasArg(Ids... ids) const {
    return getLastArg(ids...) != nullptr;
  }
  bool hasFlag(unsigned pos, unsigned neg, bool def) const {
    if (Arg *a = getLastArg(pos, neg))
      return a->id == pos;
    return def;
  }
  StringRef getLastArgValue(unsigned id, StringRef def = "") const {
    if (Arg *a = last[id])
      return a->value;
    return def;
  }
};

// Like cl::TokenizeGNUCommandLine / cl::TokenizeWindowsCommandLine.
using TokenizerCallback = void (*)(StringRef src,
                                   std::vector<const char *> &newArgv);
void tokenizeGNUCommandLine(StringRef src, std::vector<const char *> &newArgv);
void tokenizeWindowsCommandLine(StringRef src,
                                std::vector<const char *> &newArgv);
// Like cl::ExpandResponseFiles: replaces @file arguments by their tokens.
bool expandResponseFiles(TokenizerCallback tokenizer,
                         std::vector<const char *> &argv);

class OptTable {
public:
  InputArgList parseArgs(ArrayRef<const char *> args, unsigned &missingIndex,
                         unsigned &missingCount) const;
  unsigned findNearest(StringRef option, std::string &nearest) const;
  // Like OptTable::printHelp(os, usage, title, ShowHidden=false,
  // ShowAllAliases=true).
  std::string getHelp(const char *usage, const char *title) const;

private:
  Arg *parseOneArg(const InputArgList &args, unsigned &index) const;
};
} // namespace opt
} // namespace lld::elf

#endif
