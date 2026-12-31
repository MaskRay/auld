//===- Glob.cpp - port of llvm/lib/Support/GlobPattern.cpp ----------------===//
#include "Support/Glob.h"
#include "ErrorHandler.h"

using namespace lld;
using namespace lld::elf;

constexpr char prefixMetacharacters[] = "?*[{\\";
constexpr char suffixMetacharacters[] = "?*[]{}\\";

// Expands character ranges and returns a bitmap.
// For example, "a-cf-hz" is expanded to "abcfghz".
static bool expand(StringRef s, std::bitset<256> &bv) {
  // Expand X-Y.
  for (;;) {
    if (s.size() < 3)
      break;
    uint8_t start = s[0];
    uint8_t end = s[2];
    // If it doesn't start with something like X-Y,
    // consume the first character and proceed.
    if (s[1] != '-') {
      bv[start] = true;
      s = s.substr(1);
      continue;
    }
    // It must be in the form of X-Y.
    // Validate it and then interpret the range.
    if (start > end)
      return false;
    for (int c = start; c <= end; ++c)
      bv[(uint8_t)c] = true;
    s = s.substr(3);
  }
  for (char c : s)
    bv[(uint8_t)c] = true;
  return true;
}

Expected<GlobPattern> GlobPattern::create(StringRef s) {
  GlobPattern pat;
  pat.pattern = s;

  // Store the prefix that does not contain any metacharacter.
  pat.prefixSize = s.find_first_of(prefixMetacharacters);
  if (pat.prefixSize == StringRef::npos) {
    pat.prefixSize = s.size();
    return pat;
  }
  s = s.substr(pat.prefixSize);

  // Just in case we stop on unmatched opening brackets.
  size_t suffixStart = s.find_last_of(suffixMetacharacters);
  if (s[suffixStart] == '\\')
    ++suffixStart;
  if (suffixStart < s.size())
    ++suffixStart;
  pat.suffixSize = s.size() - suffixStart;
  s = s.substr(0, suffixStart);

  pat.hasSubGlob = true;
  pat.pat = s.str();
  for (size_t i = 0, e = s.size(); i != e; ++i) {
    if (s[i] == '[') {
      // ']' is allowed as the first character of a character class. '[]' is
      // invalid. So, just skip the first character.
      ++i;
      size_t j = s.find(']', i + 1);
      if (j == StringRef::npos)
        return makeError<GlobPattern>("invalid glob pattern, unmatched '['");
      StringRef chars = s.substr(i, j - i);
      bool invert = s[i] == '^' || s[i] == '!';
      if (invert)
        chars = chars.drop_front();
      std::bitset<256> bv;
      if (!expand(chars, bv))
        return makeError<GlobPattern>("invalid glob pattern: " + s.str());
      if (invert)
        bv.flip();
      pat.brackets.push_back(Bracket{j + 1, bv});
      i = j;
    } else if (s[i] == '\\') {
      if (++i == e)
        return makeError<GlobPattern>("invalid glob pattern, stray '\\'");
    }
  }
  return pat;
}

bool GlobPattern::match(StringRef s) const {
  if (!hasSubGlob)
    return s == pattern;
  if (!s.consume_front(prefix()))
    return false;
  if (!s.consume_back(suffix()))
    return false;
  return matchSubGlob(s);
}

// Splits the pattern at '*' and matches each segment at its first occurrence
// past the previous match.
bool GlobPattern::matchSubGlob(StringRef str) const {
  const char *p = pat.data(), *segmentBegin = nullptr, *s = str.data(),
             *savedS = s;
  const char *const pEnd = p + pat.size(), *const end = s + str.size();
  size_t b = 0, savedB = 0;
  while (s != end) {
    if (p == pEnd)
      ;
    else if (*p == '*') {
      // The non-* substring on the left of '*' matches the tail of S. Save the
      // positions to be used by backtracking if we see a mismatch later.
      segmentBegin = ++p;
      if (p == pEnd)
        return true;
      savedS = s;
      savedB = b;
      continue;
    } else if (*p == '[') {
      if (brackets[b].bytes[uint8_t(*s)]) {
        p = pat.data() + brackets[b++].nextOffset;
        ++s;
        continue;
      }
    } else if (*p == '\\') {
      if (*++p == *s) {
        ++p;
        ++s;
        continue;
      }
    } else if (*p == *s || *p == '?') {
      ++p;
      ++s;
      continue;
    }
    if (!segmentBegin)
      return false;
    // We have seen a '*'. Backtrack to the saved positions. Shift the S
    // position to probe the next starting position in the segment.
    p = segmentBegin;
    s = ++savedS;
    b = savedB;
    // Skip the positions that cannot match the segment's first byte.
    if (*p != '?' && *p != '[' && *p != '\\') {
      s = static_cast<const char *>(memchr(s, *p, end - s));
      if (!s)
        return false;
      savedS = s;
    }
  }
  // All bytes in Str have been matched. Return true if the rest part of Pat is
  // empty or contains only '*'.
  return StringRef(pat).find_first_not_of('*', p - pat.data()) ==
         StringRef::npos;
}

bool elf::hasWildcard(StringRef s) {
  return s.find_first_of("?*[") != StringRef::npos;
}

static bool isExact(StringRef pattern) {
  return pattern.size() > 2 && pattern.starts_with("\"") &&
         pattern.ends_with("\"");
}

SingleStringMatcher::SingleStringMatcher(StringRef pattern)
    : exactMatch(isExact(pattern)),
      globPatternMatcher(*GlobPattern::create("")) {
  if (exactMatch) {
    exactPattern = pattern.substr(1, pattern.size() - 2);
  } else {
    Expected<GlobPattern> glob = GlobPattern::create(pattern);
    if (!glob) {
      error(glob.takeError() + ": " + pattern);
      return;
    }
    if (glob->prefix().size() == pattern.size()) {
      exactMatch = true;
      exactPattern = pattern;
    } else {
      globPatternMatcher = std::move(*glob);
    }
  }
}

bool SingleStringMatcher::match(StringRef s) const {
  return exactMatch ? (exactPattern == s) : globPatternMatcher.match(s);
}
