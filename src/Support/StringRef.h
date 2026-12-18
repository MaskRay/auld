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
class StringRef {
  const char *d = nullptr;
  size_t n = 0;

public:
  static constexpr size_t npos = ~size_t(0);
  using iterator = const char *;
  using const_iterator = const char *;
  using value_type = char;

  constexpr StringRef() = default;
  constexpr StringRef(std::nullptr_t) = delete;
  constexpr StringRef(const char *s)
      : d(s), n(s ? std::char_traits<char>::length(s) : 0) {}
  constexpr StringRef(const char *s, size_t len) : d(s), n(len) {}
  StringRef(const std::string &s) : d(s.data()), n(s.size()) {}
  constexpr StringRef(std::string_view s) : d(s.data()), n(s.size()) {}

  constexpr const char *data() const { return d; }
  constexpr size_t size() const { return n; }
  constexpr bool empty() const { return n == 0; }
  constexpr const char *begin() const { return d; }
  constexpr const char *end() const { return d + n; }
  constexpr char front() const { return d[0]; }
  constexpr char back() const { return d[n - 1]; }
  constexpr char operator[](size_t i) const { return d[i]; }

  std::string str() const { return d ? std::string(d, n) : std::string(); }
  constexpr operator std::string_view() const { return {d, n}; }
  explicit operator std::string() const { return str(); }

  bool equals(StringRef r) const {
    return n == r.n && (n == 0 || memcmp(d, r.d, n) == 0);
  }
  int compare(StringRef r) const {
    if (size_t m = std::min(n, r.n))
      if (int c = memcmp(d, r.d, m))
        return c < 0 ? -1 : 1;
    return n == r.n ? 0 : n < r.n ? -1 : 1;
  }
  static char toLower(char c) {
    return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
  }
  int compare_insensitive(StringRef r) const {
    size_t m = std::min(n, r.n);
    for (size_t i = 0; i != m; ++i) {
      unsigned char a = toLower(d[i]), b = toLower(r.d[i]);
      if (a != b)
        return a < b ? -1 : 1;
    }
    return n == r.n ? 0 : n < r.n ? -1 : 1;
  }
  bool equals_insensitive(StringRef r) const {
    return n == r.n && compare_insensitive(r) == 0;
  }

  bool starts_with(StringRef p) const {
    return n >= p.n && (p.n == 0 || memcmp(d, p.d, p.n) == 0);
  }
  bool starts_with(char c) const { return n && d[0] == c; }
  bool ends_with(StringRef s) const {
    return n >= s.n && (s.n == 0 || memcmp(d + n - s.n, s.d, s.n) == 0);
  }
  bool starts_with_insensitive(StringRef p) const {
    return n >= p.n && substr(0, p.n).equals_insensitive(p);
  }
  bool ends_with_insensitive(StringRef s) const {
    return n >= s.n && substr(n - s.n).equals_insensitive(s);
  }

  size_t find(char c, size_t from = 0) const {
    if (from >= n)
      return npos;
    const void *p = memchr(d + from, c, n - from);
    return p ? static_cast<const char *>(p) - d : npos;
  }
  size_t find(StringRef s, size_t from = 0) const {
    return std::string_view(d, n).find(std::string_view(s.d, s.n), from);
  }
  size_t rfind(char c, size_t from = npos) const {
    return std::string_view(d, n).rfind(c, from);
  }
  size_t find_first_of(StringRef chars, size_t from = 0) const {
    return std::string_view(d, n).find_first_of(
        std::string_view(chars.d, chars.n), from);
  }
  size_t find_first_not_of(StringRef chars, size_t from = 0) const {
    return std::string_view(d, n).find_first_not_of(
        std::string_view(chars.d, chars.n), from);
  }
  size_t find_first_not_of(char c, size_t from = 0) const {
    return std::string_view(d, n).find_first_not_of(c, from);
  }
  size_t find_last_of(StringRef chars, size_t from = npos) const {
    return std::string_view(d, n).find_last_of(
        std::string_view(chars.d, chars.n), from);
  }
  size_t find_last_not_of(StringRef chars, size_t from = npos) const {
    return std::string_view(d, n).find_last_not_of(
        std::string_view(chars.d, chars.n), from);
  }
  size_t find_last_not_of(char c, size_t from = npos) const {
    return std::string_view(d, n).find_last_not_of(c, from);
  }
  bool contains(StringRef s) const { return find(s) != npos; }
  bool contains(char c) const { return find(c) != npos; }
  size_t count(char c) const { return std::count(begin(), end(), c); }

  constexpr StringRef substr(size_t start, size_t len = npos) const {
    start = std::min(start, n);
    return {d + start, std::min(len, n - start)};
  }
  constexpr StringRef take_front(size_t k = 1) const {
    return {d, std::min(k, n)};
  }
  constexpr StringRef take_back(size_t k = 1) const {
    return k >= n ? *this : StringRef(d + n - k, k);
  }
  constexpr StringRef drop_front(size_t k = 1) const { return substr(k); }
  constexpr StringRef drop_back(size_t k = 1) const { return {d, n - k}; }
  constexpr StringRef slice(size_t start, size_t end) const {
    start = std::min(start, n);
    end = std::clamp(end, start, n);
    return {d + start, end - start};
  }

  bool consume_front(StringRef p) {
    if (!starts_with(p))
      return false;
    *this = substr(p.n);
    return true;
  }
  bool consume_back(StringRef s) {
    if (!ends_with(s))
      return false;
    n -= s.n;
    return true;
  }
  bool consume_front_insensitive(StringRef p) {
    if (!starts_with_insensitive(p))
      return false;
    *this = substr(p.n);
    return true;
  }

  std::pair<StringRef, StringRef> split(char sep) const {
    size_t i = find(sep);
    if (i == npos)
      return {*this, StringRef()};
    return {substr(0, i), substr(i + 1)};
  }
  // Like llvm::StringRef::split(SmallVectorImpl&, sep, maxSplit, keepEmpty).
  template <class Vec>
  void split(Vec &out, char sep, int maxSplit = -1,
             bool keepEmpty = true) const {
    StringRef s = *this;
    while (maxSplit-- != 0) {
      size_t i = s.find(sep);
      if (i == npos)
        break;
      if (keepEmpty || i > 0)
        out.push_back(s.substr(0, i));
      s = s.substr(i + 1);
    }
    if (keepEmpty || !s.empty())
      out.push_back(s);
  }

  StringRef ltrim(StringRef chars = " \t\n\v\f\r") const {
    return drop_front(std::min(n, find_first_not_of(chars)));
  }
  StringRef rtrim(StringRef chars = " \t\n\v\f\r") const {
    return drop_back(n - std::min(n, find_last_not_of(chars) + 1));
  }
  StringRef rtrim(char c) const {
    return drop_back(n - std::min(n, find_last_not_of(c) + 1));
  }
  StringRef trim(StringRef chars = " \t\n\v\f\r") const {
    return ltrim(chars).rtrim(chars);
  }

  std::string lower() const {
    std::string r(d, n);
    for (char &c : r)
      c = toLower(c);
    return r;
  }

  // llvm::StringRef::getAsInteger: returns true on error.
  template <class T> bool getAsInteger(unsigned radix, T &result) const;

  unsigned edit_distance(StringRef other, bool allowReplacements = true,
                         unsigned maxEditDistance = 0) const;
};

inline bool operator==(StringRef a, StringRef b) { return a.equals(b); }
inline bool operator!=(StringRef a, StringRef b) { return !a.equals(b); }
inline bool operator<(StringRef a, StringRef b) { return a.compare(b) < 0; }
inline bool operator<=(StringRef a, StringRef b) { return a.compare(b) <= 0; }
inline bool operator>(StringRef a, StringRef b) { return a.compare(b) > 0; }
inline bool operator>=(StringRef a, StringRef b) { return a.compare(b) >= 0; }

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
inline std::string &operator+=(std::string &a, StringRef b) {
  a.append(b.data(), b.size());
  return a;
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

template <> struct std::hash<lld::elf::StringRef> {
  size_t operator()(lld::elf::StringRef s) const {
    return std::hash<std::string_view>()(std::string_view(s.data(), s.size()));
  }
};

#endif
