//===- ADT.h - small containers and casts with LLVM's names -----*- C++ -*-===//

// Main-thread convenience types so that lld code ports by name. Hot parallel
// paths use arenas and the concurrent tables instead.
#ifndef LLD_ELF_ADT_H
#define LLD_ELF_ADT_H

#include "Support/StringRef.h"
#include <cassert>
#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <type_traits>
#include <vector>

#define LLVM_LIKELY(x) __builtin_expect(!!(x), 1)
#define LLVM_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define LLVM_ATTRIBUTE_ALWAYS_INLINE inline __attribute__((always_inline))
#define LLVM_ATTRIBUTE_NOINLINE __attribute__((noinline))
#define llvm_unreachable(msg) __builtin_unreachable()
#define LLVM_PREFERRED_TYPE(T)

namespace lld::elf {
//===--- Casting: isa/cast/dyn_cast over a static classof(const From *) ---===//
template <class To, class From> inline bool isa(const From *v) {
  return To::classof(v);
}
template <class To, class From>
  requires(!std::is_pointer_v<From>)
inline bool isa(const From &v) {
  return To::classof(&v);
}
template <class To, class From> inline To *cast(From *v) {
  assert(isa<To>(v));
  return static_cast<To *>(v);
}
template <class To, class From> inline const To *cast(const From *v) {
  assert(isa<To>(v));
  return static_cast<const To *>(v);
}
template <class To, class From>
  requires(!std::is_pointer_v<From>)
inline To &cast(From &v) {
  assert(isa<To>(v));
  return static_cast<To &>(v);
}
template <class To, class From>
  requires(!std::is_pointer_v<From>)
inline const To &cast(const From &v) {
  assert(isa<To>(v));
  return static_cast<const To &>(v);
}
template <class To, class From> inline To *dyn_cast(From *v) {
  return To::classof(v) ? static_cast<To *>(v) : nullptr;
}
template <class To, class From> inline const To *dyn_cast(const From *v) {
  return To::classof(v) ? static_cast<const To *>(v) : nullptr;
}

//===--- ArrayRef ---===//
template <class T> class ArrayRef {
  const T *d = nullptr;
  size_t n = 0;

public:
  using value_type = T;
  using iterator = const T *;
  constexpr ArrayRef() = default;
  constexpr ArrayRef(const T *d, size_t n) : d(d), n(n) {}
  constexpr ArrayRef(const T *b, const T *e) : d(b), n(e - b) {}
  ArrayRef(const std::vector<T> &v) : d(v.data()), n(v.size()) {}
  constexpr ArrayRef(std::initializer_list<T> il)
      : d(il.begin()), n(il.size()) {}
  template <size_t N> constexpr ArrayRef(const T (&a)[N]) : d(a), n(N) {}
  constexpr const T *data() const { return d; }
  constexpr size_t size() const { return n; }
  constexpr bool empty() const { return n == 0; }
  constexpr const T *begin() const { return d; }
  constexpr const T *end() const { return d + n; }
  constexpr const T &operator[](size_t i) const { return d[i]; }
  constexpr const T &front() const { return d[0]; }
  constexpr const T &back() const { return d[n - 1]; }
  constexpr ArrayRef slice(size_t start, size_t len) const {
    return {d + start, len};
  }
  constexpr ArrayRef slice(size_t start) const {
    return {d + start, n - start};
  }
  constexpr ArrayRef drop_front(size_t k = 1) const { return slice(k); }
  constexpr ArrayRef drop_back(size_t k = 1) const { return {d, n - k}; }
  constexpr ArrayRef take_front(size_t k = 1) const {
    return {d, std::min(k, n)};
  }
  std::vector<T> vec() const { return std::vector<T>(d, d + n); }
};

template <class T> class MutableArrayRef {
  T *d = nullptr;
  size_t n = 0;

public:
  constexpr MutableArrayRef() = default;
  constexpr MutableArrayRef(T *d, size_t n) : d(d), n(n) {}
  MutableArrayRef(std::vector<T> &v) : d(v.data()), n(v.size()) {}
  constexpr T *data() const { return d; }
  constexpr size_t size() const { return n; }
  constexpr bool empty() const { return n == 0; }
  constexpr T *begin() const { return d; }
  constexpr T *end() const { return d + n; }
  constexpr T &operator[](size_t i) const { return d[i]; }
  constexpr T &front() const { return d[0]; }
  constexpr T &back() const { return d[n - 1]; }
  constexpr MutableArrayRef slice(size_t start, size_t len) const {
    return {d + start, len};
  }
  constexpr MutableArrayRef slice(size_t start) const {
    return {d + start, n - start};
  }
  operator ArrayRef<T>() const { return {d, n}; }
};

inline StringRef toStringRef(ArrayRef<uint8_t> a) {
  return {reinterpret_cast<const char *>(a.data()), a.size()};
}
inline ArrayRef<uint8_t> arrayRefFromStringRef(StringRef s) {
  return {reinterpret_cast<const uint8_t *>(s.data()), s.size()};
}

//===--- SmallVector: std::vector plus the LLVM members lld uses ---===//
template <class T, unsigned N = 0> class SmallVector : public std::vector<T> {
public:
  using std::vector<T>::vector;
  using std::vector<T>::insert;
  SmallVector() = default;
  SmallVector(ArrayRef<T> a) : std::vector<T>(a.begin(), a.end()) {}
  template <class It> void append(It b, It e) {
    this->insert(this->end(), b, e);
  }
  template <class R> void append(const R &r) {
    this->insert(this->end(), std::begin(r), std::end(r));
  }
  void append(size_t n, const T &v) { this->insert(this->end(), n, v); }
  T pop_back_val() {
    T v = std::move(this->back());
    this->pop_back();
    return v;
  }
  void truncate(size_t n) { this->resize(n); }
  operator ArrayRef<T>() const { return {this->data(), this->size()}; }
};
template <class T> using SmallVectorImpl = std::vector<T>;

//===--- Range helpers ---===//
template <class R, class T> bool is_contained(const R &r, const T &x) {
  return std::find(std::begin(r), std::end(r), x) != std::end(r);
}
template <class T, class U>
bool is_contained(std::initializer_list<T> r, const U &x) {
  return std::find(r.begin(), r.end(), x) != r.end();
}
template <class R, class F> auto find_if(R &&r, F f) {
  return std::find_if(std::begin(r), std::end(r), f);
}
template <class R, class F> bool any_of(R &&r, F f) {
  return std::any_of(std::begin(r), std::end(r), f);
}
template <class R, class F> bool all_of(R &&r, F f) {
  return std::all_of(std::begin(r), std::end(r), f);
}
template <class R, class F> void erase_if(R &r, F f) { std::erase_if(r, f); }
template <class R, class F> void sort(R &r, F f) {
  std::sort(std::begin(r), std::end(r), f);
}
template <class R, class F> void stable_sort(R &r, F f) {
  std::stable_sort(std::begin(r), std::end(r), f);
}

std::string join(ArrayRef<StringRef> v, StringRef sep);

//===--- Math ---===//
constexpr bool isPowerOf2_64(uint64_t v) { return v && !(v & (v - 1)); }
constexpr bool isPowerOf2_32(uint32_t v) { return v && !(v & (v - 1)); }
constexpr uint64_t alignTo(uint64_t v, uint64_t a) {
  return (v + a - 1) / a * a;
}
constexpr uint64_t alignToPowerOf2(uint64_t v, uint64_t a) {
  return (v + a - 1) & -a;
}
constexpr uint64_t alignDown(uint64_t v, uint64_t a) { return v / a * a; }
inline unsigned countr_zero(uint64_t v) { return v ? __builtin_ctzll(v) : 64; }
inline unsigned countl_zero(uint64_t v) { return v ? __builtin_clzll(v) : 64; }
inline unsigned Log2_64(uint64_t v) { return 63 - countl_zero(v); }
inline uint64_t bit_ceil(uint64_t v) {
  return v <= 1 ? 1 : uint64_t(1) << (64 - countl_zero(v - 1));
}
// 0 if v is 0 or the result does not fit.
inline uint64_t PowerOf2Ceil(uint64_t v) {
  return !v || v > UINT64_MAX / 2 ? 0 : bit_ceil(v);
}
template <unsigned N> constexpr bool isInt(int64_t x) {
  return N >= 64 ||
         (-(int64_t(1) << (N - 1)) <= x && x < (int64_t(1) << (N - 1)));
}
template <unsigned N> constexpr bool isUInt(uint64_t x) {
  return N >= 64 || x < (uint64_t(1) << N);
}
constexpr int64_t SignExtend64(uint64_t x, unsigned b) {
  return int64_t(x << (64 - b)) >> (64 - b);
}
constexpr int64_t minIntN(unsigned n) {
  return n == 64 ? INT64_MIN : -(int64_t(1) << (n - 1));
}
constexpr int64_t maxIntN(unsigned n) {
  return n == 64 ? INT64_MAX : (int64_t(1) << (n - 1)) - 1;
}
constexpr uint64_t maxUIntN(unsigned n) {
  return n == 64 ? UINT64_MAX : (uint64_t(1) << n) - 1;
}
} // namespace lld::elf

#include "Support/DenseMap.h"

#endif
