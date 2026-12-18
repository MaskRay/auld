//===- Option.cpp - llvm/lib/Option semantics for lld's table -------------===//
#include "Option.h"
#include "Support/File.h"
#include <cerrno>
#include <climits>
#include <map>
#include <unistd.h>

namespace lld::elf::opt {
enum { HelpHidden = 1 };

struct Info {
  const char *const *prefixes; // nullptr-terminated
  StringRef name;
  uint16_t id;
  OptionClass kind;
  uint8_t flags;
  uint16_t alias;
  const char *aliasArgs; // NUL-separated, ends with an empty string
  const char *help;
  const char *metavar;
};

#define OPTION_PREFIXES(N, ...)                                                \
  static const char *const prefixes##N[] = {__VA_ARGS__, nullptr};
#include "Options.inc"
#undef OPTION_PREFIXES

static const Info infos[] = {
#define OPTION(ID, KIND, PREFIXES, NAME, ALIAS, ALIASARGS, FLAGS, HELP,        \
               METAVAR)                                                        \
  {prefixes##PREFIXES, NAME,      OPT_##ID, KIND##Class, FLAGS,                \
   OPT_##ALIAS,        ALIASARGS, HELP,     METAVAR},
#include "Options.inc"
#undef OPTION
};
static constexpr unsigned numInfos = sizeof(infos) / sizeof(infos[0]);
// <input> and <unknown> come first and are not searchable.
static constexpr unsigned firstSearchable = 2;
static const char prefixChars[] = "-";

static const Info *getInfo(unsigned id) { return &infos[id - 1]; }

// llvm::StrCmpOptionName with FallbackCaseSensitive=false.
static int strCmpOptionName(StringRef a, StringRef b) {
  size_t minSize = std::min(a.size(), b.size());
  if (int res = a.substr(0, minSize).compare_insensitive(b.substr(0, minSize)))
    return res;
  if (a.size() == b.size())
    return 0;
  return a.size() == minSize ? 1 : -1;
}

static bool isInput(StringRef arg) {
  return arg == "-" || !arg.starts_with("-");
}

static unsigned matchOption(const Info *i, StringRef str) {
  for (const char *const *p = i->prefixes; *p; ++p) {
    StringRef prefix = *p;
    if (str.starts_with(prefix) &&
        str.substr(prefix.size()).starts_with(i->name))
      return prefix.size() + i->name.size();
  }
  return 0;
}

static const char *makeArgString(StringRef s) {
  return StringSaver().save(s).data();
}

static std::string getPrefixedName(const Info *info) {
  return StringRef(info->prefixes[0] ? info->prefixes[0] : "") + info->name;
}

OptionClass getOptionKind(unsigned id) { return getInfo(id)->kind; }

// Option::acceptInternal for the option kinds lld's table uses.
static Arg *acceptInternal(const Info *info, const InputArgList &args,
                           StringRef curArg, unsigned &index) {
  const char *rest = args.getArgString(index) + curArg.size();
  auto arg = [&](unsigned i, const char *value) {
    return make<Arg>(Arg{info->id, info->id, uint16_t(curArg.size()), false, i,
                         curArg, value});
  };
  auto separate = [&]() -> Arg * {
    index += 2;
    if (index > args.getNumInputArgStrings() ||
        args.getArgString(index - 1) == nullptr)
      return nullptr;
    return arg(index - 2, args.getArgString(index - 1));
  };
  switch (info->kind) {
  case FlagClass:
    if (*rest)
      return nullptr;
    return arg(index++, nullptr);
  case JoinedClass:
    return arg(index++, rest);
  case SeparateClass:
    if (*rest)
      return nullptr;
    return separate();
  case JoinedOrSeparateClass:
    if (*rest)
      return arg(index++, rest);
    return separate();
  case SeparateOrEqClass:
    if (*rest == '=')
      return arg(index++, rest + 1);
    if (*rest)
      return nullptr;
    return separate();
  default:
    return nullptr;
  }
}

// Option::accept: an alias gives an Arg of the option it aliases.
static Arg *accept(const Info *info, const InputArgList &args, StringRef curArg,
                   unsigned &index) {
  Arg *a = acceptInternal(info, args, curArg, index);
  if (!a)
    return nullptr;
  const Info *unaliased = info;
  while (unaliased->alias != OPT_INVALID)
    unaliased = getInfo(unaliased->alias);
  if (unaliased == info)
    return a;
  a->id = unaliased->id;
  a->spelling = makeArgString(getPrefixedName(unaliased));
  // No alias in lld's table has more than one value.
  if (info->kind == FlagClass)
    a->value = *info->aliasArgs                 ? info->aliasArgs
               : unaliased->kind == JoinedClass ? ""
                                                : nullptr;
  return a;
}

// OptTable::internalParseOneArg (lld does not enable grouped short options).
Arg *OptTable::parseOneArg(const InputArgList &args, unsigned &index) const {
  unsigned prev = index;
  const char *cstr = args.getArgString(index);
  StringRef str = cstr;

  if (isInput(str))
    return make<Arg>(Arg{OPT_INPUT, OPT_INPUT, 0, false, index++, str, cstr});

  const Info *start = infos + firstSearchable;
  const Info *end = infos + numInfos;
  StringRef name = str.ltrim(prefixChars);
  start = std::lower_bound(start, end, name, [](const Info &i, StringRef n) {
    return strCmpOptionName(i.name, n) < 0;
  });

  for (; start != end; ++start) {
    unsigned argSize = 0;
    for (; start != end; ++start)
      if ((argSize = matchOption(start, str)))
        break;
    if (start == end)
      break;
    if (Arg *a = accept(start, args, StringRef(cstr, argSize), index))
      return a;
    // Otherwise, see if the argument is missing.
    if (prev != index)
      return nullptr;
  }
  return make<Arg>(Arg{OPT_UNKNOWN, OPT_UNKNOWN, 0, false, index++, str, cstr});
}

InputArgList::InputArgList(ArrayRef<const char *> a)
    : argStrings(a.begin(), a.end()), first(numInfos + 1), last(numInfos + 1),
      numInputArgStrings(a.size()) {}

void InputArgList::append(Arg *a) {
  args.push_back(a);
  (last[a->id] ? last[a->id]->next : first[a->id]) = a;
  last[a->id] = a;
}

InputArgList OptTable::parseArgs(ArrayRef<const char *> argArr,
                                 unsigned &missingIndex,
                                 unsigned &missingCount) const {
  InputArgList args(argArr);
  missingIndex = missingCount = 0;
  unsigned index = 0, end = argArr.size();
  while (index < end) {
    // Ignore nullptrs, they are response file's EOL markers.
    if (args.getArgString(index) == nullptr) {
      ++index;
      continue;
    }
    // Ignore empty arguments (other things may still take them as arguments).
    if (!*args.getArgString(index)) {
      ++index;
      continue;
    }
    unsigned prev = index;
    Arg *a = parseOneArg(args, index);
    if (!a) {
      missingIndex = prev;
      missingCount = index - prev - 1;
      break;
    }
    args.append(a);
  }
  return args;
}

std::string Arg::getAsString(const InputArgList &args) const {
  StringRef typed(args.getArgString(index), typedSize);
  switch (getInfo(typedId)->kind) {
  case InputClass:
  case UnknownClass:
    return value;
  case FlagClass:
    return typed.str();
  case JoinedClass:
    return typed + value;
  case SeparateOrEqClass:
    return typed + "=" + value;
  default:
    return typed + " " + value;
  }
}

// OptTable::internalFindNearest with MinimumLength=4, MaximumDistance=UINT_MAX.
unsigned OptTable::findNearest(StringRef option, std::string &nearest) const {
  unsigned bestDistance = UINT_MAX;
  std::string candidate;
  std::string normalizedName;

  for (const Info *ci = infos + firstSearchable; ci != infos + numInfos; ++ci) {
    StringRef candidateName = ci->name;
    if (candidateName.size() < 4)
      continue;
    if (!ci->prefixes[0])
      continue;

    // Now check if the candidate ends with a character commonly used when
    // delimiting an option from its value, such as '=' or ':'.
    char last = candidateName.back();
    bool candidateHasDelimiter = last == '=' || last == ':';
    StringRef rhs;
    if (candidateHasDelimiter) {
      auto [l, r] = option.split(last);
      normalizedName = l.str();
      rhs = r;
      if (option.find(last) == normalizedName.size())
        normalizedName += last;
    } else if (ci->kind == SeparateOrEqClass) {
      normalizedName = option.split('=').first.str();
      rhs = option.drop_front(normalizedName.size());
    } else {
      normalizedName = option.str();
    }

    for (const char *const *p = ci->prefixes; *p; ++p) {
      StringRef candidatePrefix = *p;
      size_t candidateSize = candidatePrefix.size() + candidateName.size(),
             normalizedSize = normalizedName.size();
      size_t absDiff = candidateSize > normalizedSize
                           ? candidateSize - normalizedSize
                           : normalizedSize - candidateSize;
      if (absDiff > bestDistance)
        continue;
      candidate = candidatePrefix + candidateName;
      unsigned distance = StringRef(candidate).edit_distance(
          normalizedName, /*allowReplacements=*/true, bestDistance);
      if (rhs.empty() && candidateHasDelimiter) {
        // The Candidate ends with a = or : delimiter, but the option passed in
        // didn't contain the delimiter (or doesn't have anything after it).
        ++distance;
      }
      if (distance < bestDistance) {
        bestDistance = distance;
        nearest = candidate + rhs;
      }
    }
  }
  return bestDistance;
}

static std::string getOptionHelpName(const Info *info) {
  std::string name = getPrefixedName(info);
  StringRef metavar = info->metavar;
  switch (info->kind) {
  case FlagClass:
    break;
  case SeparateOrEqClass:
    name += '=';
    name += metavar.empty() ? StringRef("<value>") : metavar;
    break;
  case SeparateClass:
  case JoinedOrSeparateClass:
    name += ' ';
    [[fallthrough]];
  case JoinedClass:
    name += metavar.empty() ? StringRef("<value>") : metavar;
    break;
  default:
    break;
  }
  return name;
}

std::string OptTable::getHelp(const char *usage, const char *title) const {
  std::string os;
  os += "OVERVIEW: ";
  os += title;
  os += "\n\nUSAGE: ";
  os += usage;
  os += "\n\n";

  struct OptionInfo {
    std::string name;
    StringRef helpText;
  };
  // lld's table has no option groups, so every option is under "OPTIONS".
  std::vector<OptionInfo> optionHelp;
  for (const Info *info = infos; info != infos + numInfos; ++info) {
    if (info->flags & HelpHidden)
      continue;
    StringRef helpText = info->help;
    if (helpText.empty() && info->alias != OPT_INVALID)
      helpText = getInfo(info->alias)->help;
    if (!helpText.empty())
      optionHelp.push_back({getOptionHelpName(info), helpText});
  }

  os += "OPTIONS:\n";
  // Find the maximum option length.
  unsigned optionFieldWidth = 0;
  for (const OptionInfo &opt : optionHelp) {
    // Limit the amount of padding we are willing to give up for alignment.
    unsigned length = opt.name.size();
    if (length <= 23)
      optionFieldWidth = std::max(optionFieldWidth, length);
  }
  const unsigned initialPad = 2;
  for (const OptionInfo &opt : optionHelp) {
    const std::string &option = opt.name;
    int pad = optionFieldWidth + initialPad;
    int firstLinePad = optionFieldWidth - int(option.size());
    os.append(initialPad, ' ');
    os += option;
    // Break on long option names.
    if (firstLinePad < 0) {
      os += "\n";
      firstLinePad = optionFieldWidth + initialPad;
      pad = firstLinePad;
    }
    SmallVector<StringRef> lines;
    opt.helpText.split(lines, '\n');
    auto it = lines.begin();
    os.append(firstLinePad + 1, ' ');
    os += *it;
    os += '\n';
    while (lines.end() != ++it) {
      os.append(pad + 1, ' ');
      os += *it;
      os += '\n';
    }
  }
  return os;
}

//===--- Response files ---===//
static bool isWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
static bool isWhitespaceOrNull(char c) { return isWhitespace(c) || c == '\0'; }
static bool isQuote(char c) { return c == '\"' || c == '\''; }

void tokenizeGNUCommandLine(StringRef src, std::vector<const char *> &newArgv) {
  std::string token;
  bool inToken = false;
  for (size_t i = 0, e = src.size(); i != e; ++i) {
    // Consume runs of whitespace.
    if (!inToken) {
      while (i != e && isWhitespace(src[i]))
        ++i;
      if (i == e)
        break;
      inToken = true;
    }
    char c = src[i];
    // Backslash escapes the next character.
    if (i + 1 < e && c == '\\') {
      ++i; // Skip the escape.
      token.push_back(src[i]);
      continue;
    }
    // Consume a quoted string.
    if (isQuote(c)) {
      ++i;
      while (i != e && src[i] != c) {
        // Backslash escapes the next character.
        if (src[i] == '\\' && i + 1 != e)
          ++i;
        token.push_back(src[i]);
        ++i;
      }
      if (i == e)
        break;
      continue;
    }
    // End the token if this is whitespace.
    if (isWhitespace(c)) {
      newArgv.push_back(makeArgString(token));
      token.clear();
      inToken = false;
      continue;
    }
    // This is a normal character. Append it.
    token.push_back(c);
  }
  // Append the last token after hitting EOF with no whitespace.
  if (inToken)
    newArgv.push_back(makeArgString(token));
}

static size_t parseBackslash(StringRef src, size_t i, std::string &token) {
  size_t e = src.size();
  int backslashCount = 0;
  // Skip the backslashes.
  do {
    ++i;
    ++backslashCount;
  } while (i != e && src[i] == '\\');

  bool followedByDoubleQuote = (i != e && src[i] == '"');
  if (followedByDoubleQuote) {
    token.append(backslashCount / 2, '\\');
    if (backslashCount % 2 == 0)
      return i - 1;
    token.push_back('"');
    return i;
  }
  token.append(backslashCount, '\\');
  return i - 1;
}

void tokenizeWindowsCommandLine(StringRef src,
                                std::vector<const char *> &newArgv) {
  std::string token;
  enum { INIT, UNQUOTED, QUOTED } state = INIT;
  for (size_t i = 0, e = src.size(); i < e; ++i) {
    switch (state) {
    case INIT: {
      // Eat whitespace before a token.
      while (i < e && isWhitespaceOrNull(src[i]))
        ++i;
      // Stop if this was trailing whitespace.
      if (i >= e)
        break;
      size_t start = i;
      while (i < e &&
             !(isWhitespaceOrNull(src[i]) || src[i] == '\\' || src[i] == '\"'))
        ++i;
      StringRef normalChars = src.slice(start, i);
      if (i >= e || isWhitespaceOrNull(src[i])) {
        // No special characters: slice out the substring and start the next
        // token.
        newArgv.push_back(makeArgString(normalChars));
      } else if (src[i] == '\"') {
        token += normalChars;
        state = QUOTED;
      } else {
        token += normalChars;
        i = parseBackslash(src, i, token);
        state = UNQUOTED;
      }
      break;
    }
    case UNQUOTED:
      if (isWhitespaceOrNull(src[i])) {
        // Whitespace means the end of the token.
        newArgv.push_back(makeArgString(token));
        token.clear();
        state = INIT;
      } else if (src[i] == '\"') {
        state = QUOTED;
      } else if (src[i] == '\\') {
        i = parseBackslash(src, i, token);
      } else {
        token.push_back(src[i]);
      }
      break;
    case QUOTED:
      if (src[i] == '\"') {
        if (i < (e - 1) && src[i + 1] == '"') {
          // Consecutive double-quotes inside a quoted string implies one
          // double-quote.
          token.push_back('"');
          ++i;
        } else {
          // Otherwise, end the quoted portion and return to the unquoted state.
          state = UNQUOTED;
        }
      } else if (src[i] == '\\') {
        i = parseBackslash(src, i, token);
      } else {
        token.push_back(src[i]);
      }
      break;
    }
  }
  if (state != INIT)
    newArgv.push_back(makeArgString(token));
}

static void writeErr(const std::string &s) {
  ssize_t r = ::write(2, s.data(), s.size());
  (void)r;
}

// ExpansionContext::expandResponseFiles with the real file system.
bool expandResponseFiles(TokenizerCallback tokenizer,
                         std::vector<const char *> &argv) {
  struct ResponseFileRecord {
    std::string file;
    size_t end;
  };
  // To detect recursive response files, use a stack of files and positions.
  std::vector<ResponseFileRecord> fileStack;
  fileStack.push_back({"", argv.size()});

  for (unsigned i = 0; i != argv.size();) {
    while (i == fileStack.back().end)
      fileStack.pop_back();
    const char *arg = argv[i];
    if (arg == nullptr || arg[0] != '@') {
      ++i;
      continue;
    }

    std::string fname = arg + 1;
    if (path::is_relative(fname)) {
      std::string abs;
      if (int err = fs::current_path(abs)) {
        writeErr("cannot get absolute path for: " + fname + ": " +
                 errnoMessage(err) + "\n");
        return false;
      }
      path::append(abs, fname);
      fname = abs;
    }

    fs::file_status st;
    if (int err = fs::status(fname.c_str(), st)) {
      if (err == ENOENT) {
        // File doesn't exist: the argument is left as is.
        ++i;
        continue;
      }
      writeErr("cannot not open file '" + fname + "': " + errnoMessage(err) +
               "\n");
      return false;
    }
    for (size_t k = 1; k < fileStack.size(); ++k) {
      fs::file_status rhs;
      if (int err = fs::status(fileStack[k].file.c_str(), rhs)) {
        writeErr("cannot open file: " + fileStack[k].file + ": " +
                 errnoMessage(err) + "\n");
        return false;
      }
      if (rhs.device == st.device && rhs.file == st.file) {
        writeErr("recursive expansion of: '" + fileStack[k].file + "'\n");
        return false;
      }
    }

    // Replace this response file argument with the tokenization of its
    // contents.
    MappedFile mf = mapFile(fname.c_str());
    if (mf.err) {
      writeErr("cannot not open file '" + fname + "': " + errnoMessage(mf.err) +
               "\n");
      return false;
    }
    StringRef str(mf.data, mf.size);
    if (str.starts_with("\xef\xbb\xbf"))
      str = str.substr(3);
    std::vector<const char *> expanded;
    tokenizer(str, expanded);

    for (ResponseFileRecord &record : fileStack)
      record.end += expanded.size() - 1;
    fileStack.push_back({fname, i + expanded.size()});
    argv.erase(argv.begin() + i);
    argv.insert(argv.begin() + i, expanded.begin(), expanded.end());
  }
  return true;
}
} // namespace lld::elf::opt
