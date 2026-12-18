//===- Glob.h - port of llvm::GlobPattern and lld's matchers ---*- C++ -*-===//
#ifndef LLD_ELF_GLOB_H
#define LLD_ELF_GLOB_H

#include "Support/ADT.h"
#include <bitset>

namespace lld::elf {
// Minimal llvm::Expected: a value or an error message.
template <class T> class Expected {
  std::optional<T> val;
  std::string err;

public:
  Expected(T v) : val(std::move(v)) {}
  struct ErrorTag {};
  Expected(ErrorTag, std::string msg) : err(std::move(msg)) {}
  explicit operator bool() const { return val.has_value(); }
  T &operator*() { return *val; }
  T *operator->() { return &*val; }
  std::string takeError() { return std::move(err); }
};
template <class T> Expected<T> makeError(std::string msg) {
  return Expected<T>(typename Expected<T>::ErrorTag(), std::move(msg));
}

// Glob with ?, *, [chars], [^chars] and \ escapes. No brace expansion, as
// lld calls GlobPattern::create without MaxSubPatterns.
class GlobPattern {
public:
  static Expected<GlobPattern> create(StringRef pat);
  bool match(StringRef s) const;
  // Returns true for glob pattern "*". Can be used to avoid expensive
  // preparation/acquisition of the input for match().
  bool isTrivialMatchAll() const {
    return pattern.size() == 1 && pattern[0] == '*';
  }
  // True if the pattern has no metacharacter: it matches itself only.
  bool isLiteral() const { return !hasSubGlob; }
  // True if the pattern is prefix() followed by "*".
  bool isPrefixOnly() const {
    return hasSubGlob && suffixSize == 0 && pat == "*";
  }
  StringRef prefix() const { return pattern.take_front(prefixSize); }
  StringRef suffix() const { return pattern.take_back(suffixSize); }

private:
  struct Bracket {
    size_t nextOffset;
    std::bitset<256> bytes;
  };
  StringRef pattern;
  size_t prefixSize = 0;
  size_t suffixSize = 0;
  // The part between prefix and suffix, empty when the pattern is a literal.
  bool hasSubGlob = false;
  std::string pat;
  std::vector<Bracket> brackets;
  bool matchSubGlob(StringRef s) const;
};

// lld/Common/Strings.h
bool hasWildcard(StringRef s);

class SingleStringMatcher {
public:
  // Create a StringPattern from Pattern to be matched exactly regardless
  // of globbing characters if ExactMatch is true.
  SingleStringMatcher(StringRef pattern);
  // Match s against this pattern, exactly if ExactMatch is true.
  bool match(StringRef s) const;
  // Returns true for pattern "*" which will match all inputs.
  bool isTrivialMatchAll() const {
    return !exactMatch && globPatternMatcher.isTrivialMatchAll();
  }
  bool isExactMatch() const { return exactMatch; }
  bool isLiteral() const {
    return exactMatch || globPatternMatcher.isLiteral();
  }
  bool isPrefixOnly() const {
    return !exactMatch && globPatternMatcher.isPrefixOnly();
  }
  // The literal text every match starts with: all of an exact pattern.
  StringRef prefix() const {
    return exactMatch ? exactPattern : globPatternMatcher.prefix();
  }

private:
  bool exactMatch;
  GlobPattern globPatternMatcher;
  StringRef exactPattern;
};

class StringMatcher {
public:
  StringMatcher() = default;
  StringMatcher(SingleStringMatcher matcher) : patterns({matcher}) {}
  void addPattern(SingleStringMatcher matcher) { patterns.push_back(matcher); }
  bool empty() const { return patterns.empty(); }
  ArrayRef<SingleStringMatcher> getPatterns() const { return patterns; }
  bool match(StringRef s) const {
    for (const SingleStringMatcher &pat : patterns)
      if (pat.match(s))
        return true;
    return false;
  }

private:
  std::vector<SingleStringMatcher> patterns;
};
} // namespace lld::elf

#endif
