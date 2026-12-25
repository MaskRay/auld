//===- StringRef.h - non-owning string with LLVM's method names -*- C++ -*-===//
#ifndef LLD_ELF_STRINGREF_H
#define LLD_ELF_STRINGREF_H

#include <algorithm>
#include <concepts>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

namespace lld::elf {
// substr and slice clamp their arguments.
class StringRef : public std::string_view {
public:
  constexpr StringRef() = default;
  constexpr StringRef(std::nullptr_t) = delete;
  constexpr StringRef(const char *s)
      : std::string_view(s ? std::string_view(s) : std::string_view()) {}
  constexpr StringRef(const char *s, size_t len) : std::string_view(s, len) {}
  StringRef(const std::string &s) : std::string_view(s) {}
  constexpr StringRef(std::string_view s) : std::string_view(s) {}

  std::string str() const { return std::string(*this); }

  // std::string_view's own versions call compare(), whose memcmp the compiler
  // does not expand for a constant argument.
  bool equals(StringRef r) const {
    return size() == r.size() &&
           (empty() || memcmp(data(), r.data(), size()) == 0);
  }
  bool starts_with(StringRef p) const {
    return size() >= p.size() && take_front(p.size()).equals(p);
  }
  bool starts_with(char c) const { return !empty() && front() == c; }
  bool ends_with(StringRef s) const {
    return size() >= s.size() && take_back(s.size()).equals(s);
  }

  static char toLower(char c) {
    return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
  }
  int compare_insensitive(StringRef r) const {
    size_t m = std::min(size(), r.size());
    for (size_t i = 0; i != m; ++i) {
      unsigned char a = toLower(data()[i]), b = toLower(r[i]);
      if (a != b)
        return a < b ? -1 : 1;
    }
    return size() == r.size() ? 0 : size() < r.size() ? -1 : 1;
  }
  bool equals_insensitive(StringRef r) const {
    return size() == r.size() && compare_insensitive(r) == 0;
  }

  bool starts_with_insensitive(StringRef p) const {
    return size() >= p.size() && substr(0, p.size()).equals_insensitive(p);
  }
  bool ends_with_insensitive(StringRef s) const {
    return size() >= s.size() &&
           substr(size() - s.size()).equals_insensitive(s);
  }

  bool contains(StringRef s) const { return find(s) != npos; }
  bool contains(char c) const { return find(c) != npos; }
  size_t count(char c) const { return std::count(begin(), end(), c); }

  constexpr StringRef substr(size_t start, size_t len = npos) const {
    start = std::min(start, size());
    return {data() + start, std::min(len, size() - start)};
  }
  constexpr StringRef take_front(size_t k = 1) const {
    return {data(), std::min(k, size())};
  }
  constexpr StringRef take_back(size_t k = 1) const {
    return k >= size() ? *this : StringRef(data() + size() - k, k);
  }
  constexpr StringRef drop_front(size_t k = 1) const { return substr(k); }
  constexpr StringRef drop_back(size_t k = 1) const {
    return {data(), size() - k};
  }
  constexpr StringRef slice(size_t start, size_t end) const {
    start = std::min(start, size());
    end = std::clamp(end, start, size());
    return {data() + start, end - start};
  }

  bool consume_front(StringRef p) {
    if (!starts_with(p))
      return false;
    remove_prefix(p.size());
    return true;
  }
  bool consume_back(StringRef s) {
    if (!ends_with(s))
      return false;
    remove_suffix(s.size());
    return true;
  }
  bool consume_front_insensitive(StringRef p) {
    if (!starts_with_insensitive(p))
      return false;
    remove_prefix(p.size());
    return true;
  }

  std::pair<StringRef, StringRef> split(char sep) const {
    size_t i = find(sep);
    if (i == npos)
      return {*this, StringRef()};
    return {substr(0, i), substr(i + 1)};
  }
  // Appends the parts between the separators, empty ones too.
  template <class Vec> void split(Vec &out, char sep) const {
    StringRef s = *this;
    for (size_t i; (i = s.find(sep)) != npos; s = s.substr(i + 1))
      out.push_back(s.substr(0, i));
    out.push_back(s);
  }

  StringRef ltrim(StringRef chars = " \t\n\v\f\r") const {
    return drop_front(std::min(size(), find_first_not_of(chars)));
  }
  StringRef rtrim(StringRef chars = " \t\n\v\f\r") const {
    return drop_back(size() - std::min(size(), find_last_not_of(chars) + 1));
  }
  StringRef rtrim(char c) const {
    return drop_back(size() - std::min(size(), find_last_not_of(c) + 1));
  }
  StringRef trim(StringRef chars = " \t\n\v\f\r") const {
    return ltrim(chars).rtrim(chars);
  }

  std::string lower() const {
    std::string r = str();
    for (char &c : r)
      c = toLower(c);
    return r;
  }

  // llvm::StringRef::getAsInteger: returns true on error.
  template <class T> bool getAsInteger(unsigned radix, T &result) const;

  unsigned edit_distance(StringRef other, unsigned maxEditDistance = 0) const;
};

inline bool operator==(StringRef a, StringRef b) { return a.equals(b); }

inline std::string operator+(StringRef a, StringRef b) {
  std::string r;
  r.reserve(a.size() + b.size());
  r.append(a.data(), a.size());
  r.append(b.data(), b.size());
  return r;
}
// Only for a std::string temporary, so that "literal" + StringRef is not
// ambiguous with the overload above.
template <class S>
  requires std::same_as<S, std::string>
inline std::string operator+(S &&a, StringRef b) {
  a.append(b.data(), b.size());
  return std::move(a);
}

// Parses s with LLVM's auto-radix rules (0x, 0b, 0o, leading 0) when radix==0.
// Returns true on error, as llvm::getAsUnsignedInteger does.
bool getAsUnsignedInteger(StringRef s, unsigned radix,
                          unsigned long long &result);
bool getAsSignedInteger(StringRef s, unsigned radix, long long &result);
bool consumeUnsignedInteger(StringRef &s, unsigned radix,
                            unsigned long long &result);

template <class T>
bool StringRef::getAsInteger(unsigned radix, T &result) const {
  if (std::is_signed_v<T>) {
    long long v;
    if (getAsSignedInteger(*this, radix, v) || static_cast<T>(v) != v)
      return true;
    result = v;
  } else {
    unsigned long long v;
    if (getAsUnsignedInteger(*this, radix, v) ||
        static_cast<unsigned long long>(static_cast<T>(v)) != v)
      return true;
    result = v;
  }
  return false;
}

// llvm::to_integer: returns true on success.
template <class T> bool to_integer(StringRef s, T &num, unsigned base = 0) {
  return !s.getAsInteger(base, num);
}

inline bool isDigit(char c) { return c >= '0' && c <= '9'; }
inline bool isAlpha(char c) {
  return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z');
}
inline bool isAlnum(char c) { return isAlpha(c) || isDigit(c); }
inline bool isSpace(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' ||
         c == '\r';
}
inline unsigned hexDigitValue(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return ~0u;
}

std::string utohexstr(uint64_t x, bool lowerCase = false, unsigned width = 0);
} // namespace lld::elf

#endif
