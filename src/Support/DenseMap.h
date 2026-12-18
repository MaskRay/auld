//===- DenseMap.h - LLVM's DenseMap and DenseSet ----------------*- C++ -*-===//

// llvm::DenseMap and DenseSet with LLVM's hashes: they iterate in lld's order.
// Inserting and erasing move entries, and invalidate references to them.
#ifndef LLD_ELF_DENSEMAP_H
#define LLD_ELF_DENSEMAP_H

#include "Support/ADT.h"
#include <new>

namespace lld::elf {
//===--- Hashes ---===//
// splitmix64's multiplier and one xor-shift.
inline uint64_t denseMix(uint64_t x) {
  x *= 0xbf58476d1ce4e5b9u;
  return x ^ (x >> 31);
}
inline unsigned combineHashValue(unsigned a, unsigned b) {
  return unsigned(denseMix(uint64_t(a) << 32 | b));
}

template <class T, class = void> struct DenseMapInfo;
template <class T> struct DenseMapInfo<T *> {
  static unsigned getHashValue(const T *p) {
    return unsigned(denseMix(reinterpret_cast<uintptr_t>(p)));
  }
  static bool isEqual(const T *a, const T *b) { return a == b; }
};
template <class T>
struct DenseMapInfo<T, std::enable_if_t<std::is_integral_v<T>>> {
  static unsigned getHashValue(const T &v) {
    if constexpr (std::is_unsigned_v<T> && sizeof(T) > sizeof(unsigned))
      return unsigned(denseMix(v));
    else
      return unsigned(v * std::make_unsigned_t<T>(37U));
  }
  static bool isEqual(const T &a, const T &b) { return a == b; }
};
template <class T, class U> struct DenseMapInfo<std::pair<T, U>> {
  static unsigned getHashValue(const std::pair<T, U> &p) {
    return combineHashValue(DenseMapInfo<T>::getHashValue(p.first),
                            DenseMapInfo<U>::getHashValue(p.second));
  }
  static bool isEqual(const std::pair<T, U> &a, const std::pair<T, U> &b) {
    return a == b;
  }
};
// XXH3 xor-ed with the execution seed of LLVM built without ABI checks.
template <> struct DenseMapInfo<StringRef> {
  static unsigned getHashValue(StringRef s);
  static bool isEqual(StringRef a, StringRef b) { return a == b; }
};
// llvm::StringMap and StringSet own their keys; lld's std::string keys hash
// as a StringRef.
template <> struct DenseMapInfo<std::string> {
  static unsigned getHashValue(StringRef s) {
    return DenseMapInfo<StringRef>::getHashValue(s);
  }
  static bool isEqual(StringRef a, StringRef b) { return a == b; }
};

struct CachedHashStringRef {
  StringRef s;
  uint32_t h;
  CachedHashStringRef(StringRef s, uint32_t h) : s(s), h(h) {}
  explicit CachedHashStringRef(StringRef s)
      : s(s), h(DenseMapInfo<StringRef>::getHashValue(s)) {}
  StringRef val() const { return s; }
  uint32_t hash() const { return h; }
  bool operator==(const CachedHashStringRef &o) const {
    return h == o.h && s == o.s;
  }
};
template <> struct DenseMapInfo<CachedHashStringRef> {
  static unsigned getHashValue(const CachedHashStringRef &k) { return k.h; }
  static bool isEqual(const CachedHashStringRef &a,
                      const CachedHashStringRef &b) {
    return a == b;
  }
};

//===--- DenseMap ---===//
template <class K, class V> struct DenseMapPair {
  K first;
  V second;
  template <class KA, class... A>
    requires(!std::is_same_v<std::remove_cvref_t<KA>, DenseMapPair>)
  DenseMapPair(KA &&k, A &&...a)
      : first(std::forward<KA>(k)), second(std::forward<A>(a)...) {}
  operator std::pair<K, V>() const { return {first, second}; }
};

template <class K, class V, class Info = DenseMapInfo<K>,
          class Bucket = DenseMapPair<K, V>>
class DenseMap {
  Bucket *buckets = nullptr;
  uint32_t *used = nullptr; // one bit per bucket, after the buckets
  unsigned numEntries = 0;
  unsigned numBuckets = 0;

  static bool isUsed(const uint32_t *u, unsigned i) {
    return u[i >> 5] >> (i & 31) & 1;
  }
  static size_t usedWords(unsigned n) { return (n + 31) / 32; }
  static size_t allocBytes(unsigned n) {
    return sizeof(Bucket) * size_t(n) + usedWords(n) * 4;
  }
  void allocate(unsigned n) {
    numBuckets = n;
    if (!n) {
      buckets = nullptr;
      used = nullptr;
      return;
    }
    static_assert(alignof(Bucket) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__);
    buckets = static_cast<Bucket *>(::operator new(allocBytes(n)));
    used = reinterpret_cast<uint32_t *>(buckets + n);
    memset(used, 0, usedWords(n) * 4);
  }
  void deallocate() {
    if (numBuckets)
      ::operator delete(buckets, allocBytes(numBuckets));
  }
  template <class Fn>
  static void forEachUsed(const uint32_t *u, unsigned n, Fn fn) {
    for (unsigned w = 0, nw = usedWords(n); w != nw; ++w)
      for (uint32_t bits = u[w]; bits; bits &= bits - 1)
        fn((w << 5) + __builtin_ctz(bits));
  }
  void destroyAll() {
    if constexpr (!std::is_trivially_destructible_v<Bucket>)
      forEachUsed(used, numBuckets, [&](unsigned i) { buckets[i].~Bucket(); });
  }
  static void relocate(Bucket *dst, Bucket *src) {
    ::new (dst) Bucket(std::move(*src));
    src->~Bucket();
  }

  // Rehashes into max(64, n) buckets, visiting the old ones in order.
  [[gnu::noinline]] void grow(unsigned n) {
    Bucket *oldBuckets = buckets;
    uint32_t *oldUsed = used;
    unsigned oldNum = numBuckets;
    allocate(std::max(64u, n));
    unsigned mask = numBuckets - 1;
    forEachUsed(oldUsed, oldNum, [&](unsigned j) {
      unsigned i = Info::getHashValue(oldBuckets[j].first) & mask;
      while (isUsed(used, i))
        i = (i + 1) & mask;
      relocate(buckets + i, oldBuckets + j);
      used[i >> 5] |= 1u << (i & 31);
    });
    if (oldNum)
      ::operator delete(oldBuckets, allocBytes(oldNum));
  }

#ifdef LLD_ELF_SANITIZE
  // Moves the buckets to a new allocation, so that ASan reports a reference
  // held across an insertion or erasure. O(n): small tables only.
  void moveBuckets(Bucket *&b) {
    if (numBuckets > 4096)
      return;
    Bucket *old = buckets;
    uint32_t *oldUsed = used;
    allocate(numBuckets);
    memcpy(used, oldUsed, usedWords(numBuckets) * 4);
    forEachUsed(used, numBuckets,
                [&](unsigned i) { relocate(buckets + i, old + i); });
    ::operator delete(old, allocBytes(numBuckets));
    b = buckets + (b - old);
  }
#endif

  // The bucket holding `k`, or the empty bucket ending its probe sequence.
  template <class L> bool lookupBucketFor(const L &k, Bucket *&found) const {
    if (!numBuckets) {
      found = nullptr;
      return false;
    }
    unsigned mask = numBuckets - 1;
    for (unsigned i = Info::getHashValue(k) & mask;; i = (i + 1) & mask) {
      found = buckets + i;
      if (LLVM_LIKELY(!isUsed(used, i)))
        return false;
      if (LLVM_LIKELY(Info::isEqual(k, found->first)))
        return true;
    }
  }
  template <class L> Bucket *doFind(const L &k) const {
    Bucket *b;
    return numEntries && lookupBucketFor(k, b) ? b : nullptr;
  }
  template <class KA, class... A>
  std::pair<Bucket *, bool> tryEmplace(KA &&k, A &&...a) {
    Bucket *b;
    if (lookupBucketFor(k, b))
      return {b, false};
    if (LLVM_UNLIKELY((numEntries + 1) * 4 >= numBuckets * 3)) {
      grow(numBuckets * 2);
      lookupBucketFor(k, b);
    }
#ifdef LLD_ELF_SANITIZE
    else
      moveBuckets(b);
#endif
    unsigned i = b - buckets;
    used[i >> 5] |= 1u << (i & 31);
    ++numEntries;
    ::new (b) Bucket(std::forward<KA>(k), std::forward<A>(a)...);
    return {b, true};
  }
  // Fills the hole at `hole` by shifting back later entries of its cluster.
  [[gnu::noinline]] void eraseBucket(Bucket *hole) {
#ifdef LLD_ELF_SANITIZE
    moveBuckets(hole);
#endif
    hole->~Bucket();
    --numEntries;
    unsigned mask = numBuckets - 1, i = hole - buckets, j = i;
    while (true) {
      j = (j + 1) & mask;
      if (!isUsed(used, j))
        break;
      unsigned ideal = Info::getHashValue(buckets[j].first);
      if (((i - ideal) & mask) < ((j - ideal) & mask)) {
        relocate(buckets + i, buckets + j);
        i = j;
      }
    }
    used[i >> 5] &= ~(1u << (i & 31));
  }

public:
  using key_type = K;
  using mapped_type = V;
  using value_type = Bucket;
  using size_type = unsigned;

  template <bool IsConst> class Iterator {
    friend class DenseMap;
    using P = std::conditional_t<IsConst, const Bucket *, Bucket *>;
    P ptr = nullptr, base = nullptr;
    const uint32_t *used = nullptr;
    unsigned n = 0;
    Iterator(P ptr, P base, const uint32_t *used, unsigned n)
        : ptr(ptr), base(base), used(used), n(n) {}
    // Moves ptr to the first used bucket at or after it, 32 buckets a step.
    void advance() {
      size_t i = ptr - base;
      if (i >= n) {
        ptr = base + n;
        return;
      }
      size_t w = i >> 5, nw = usedWords(n);
      uint32_t bits = used[w] & (~0u << (i & 31));
      while (!bits) {
        if (++w == nw) {
          ptr = base + n;
          return;
        }
        bits = used[w];
      }
      ptr = base + (w << 5) + __builtin_ctz(bits);
    }

  public:
    using difference_type = ptrdiff_t;
    using value_type = std::conditional_t<IsConst, const Bucket, Bucket>;
    using pointer = value_type *;
    using reference = value_type &;
    using iterator_category = std::forward_iterator_tag;
    Iterator() = default;
    operator Iterator<true>() const { return {ptr, base, used, n}; }
    reference operator*() const { return *ptr; }
    pointer operator->() const { return ptr; }
    bool operator==(const Iterator &o) const { return ptr == o.ptr; }
    Iterator &operator++() {
      ++ptr;
      advance();
      return *this;
    }
  };
  using iterator = Iterator<false>;
  using const_iterator = Iterator<true>;

  DenseMap() = default;
  DenseMap(const DenseMap &) = delete;
  DenseMap(DenseMap &&o) { swap(o); }
  ~DenseMap() {
    destroyAll();
    deallocate();
  }
  DenseMap &operator=(DenseMap &&o) {
    DenseMap(std::move(o)).swap(*this);
    return *this;
  }
  void swap(DenseMap &o) {
    std::swap(buckets, o.buckets);
    std::swap(used, o.used);
    std::swap(numEntries, o.numEntries);
    std::swap(numBuckets, o.numBuckets);
  }

  iterator begin() {
    iterator it(buckets, buckets, used, numBuckets);
    if (numEntries)
      it.advance();
    else
      it.ptr = buckets + numBuckets;
    return it;
  }
  iterator end() { return {buckets + numBuckets, buckets, used, numBuckets}; }
  const_iterator begin() const { return const_cast<DenseMap *>(this)->begin(); }
  const_iterator end() const { return const_cast<DenseMap *>(this)->end(); }

  bool empty() const { return numEntries == 0; }
  unsigned size() const { return numEntries; }
  // Shrinks a table that is less than 1/4 full to twice the entries rounded
  // up to a power of two, at least 64.
  void clear() {
    if (!numEntries)
      return;
    destroyAll();
    unsigned n = numBuckets;
    if (numEntries * 4 < n && n > 64)
      n = std::max<unsigned>(64, PowerOf2Ceil(numEntries) * 2);
    numEntries = 0;
    if (n == numBuckets) {
      memset(used, 0, usedWords(n) * 4);
      return;
    }
    deallocate();
    allocate(n);
  }

  bool contains(const K &k) const { return doFind(k); }
  unsigned count(const K &k) const { return contains(k); }
  iterator find(const K &k) {
    Bucket *b = doFind(k);
    return b ? iterator(b, buckets, used, numBuckets) : end();
  }
  const_iterator find(const K &k) const {
    return const_cast<DenseMap *>(this)->find(k);
  }
  V lookup(const K &k) const {
    Bucket *b = doFind(k);
    return b ? b->second : V();
  }

  template <class... A>
  std::pair<iterator, bool> try_emplace(const K &k, A &&...a) {
    auto [b, inserted] = tryEmplace(k, std::forward<A>(a)...);
    return {iterator(b, buckets, used, numBuckets), inserted};
  }
  template <class... A> std::pair<iterator, bool> try_emplace(K &&k, A &&...a) {
    auto [b, inserted] = tryEmplace(std::move(k), std::forward<A>(a)...);
    return {iterator(b, buckets, used, numBuckets), inserted};
  }
  std::pair<iterator, bool> insert(std::pair<K, V> &&kv) {
    return try_emplace(std::move(kv.first), std::move(kv.second));
  }
  V &operator[](const K &k) { return tryEmplace(k).first->second; }
  V &operator[](K &&k) { return tryEmplace(std::move(k)).first->second; }

  bool erase(const K &k) {
    Bucket *b = doFind(k);
    if (!b)
      return false;
    eraseBucket(b);
    return true;
  }
  void erase(iterator it) { eraseBucket(it.ptr); }
};

//===--- DenseSet ---===//
struct DenseSetEmpty {};
template <class K> struct DenseSetPair {
  K first;
  template <class KA>
    requires(!std::is_same_v<std::remove_cvref_t<KA>, DenseSetPair>)
  DenseSetPair(KA &&k) : first(std::forward<KA>(k)) {}
};

template <class K, class Info = DenseMapInfo<K>> class DenseSet {
  using Map = DenseMap<K, DenseSetEmpty, Info, DenseSetPair<K>>;
  Map map;

public:
  using value_type = K;
  using size_type = unsigned;
  class iterator {
    friend class DenseSet;
    typename Map::const_iterator it;
    iterator(typename Map::const_iterator it) : it(it) {}

  public:
    using difference_type = ptrdiff_t;
    using value_type = K;
    using pointer = const K *;
    using reference = const K &;
    using iterator_category = std::forward_iterator_tag;
    iterator() = default;
    const K &operator*() const { return it->first; }
    const K *operator->() const { return &it->first; }
    bool operator==(const iterator &o) const { return it == o.it; }
    iterator &operator++() {
      ++it;
      return *this;
    }
  };
  using const_iterator = iterator;

  DenseSet() = default;

  iterator begin() const { return map.begin(); }
  iterator end() const { return map.end(); }
  bool empty() const { return map.empty(); }
  unsigned size() const { return map.size(); }
  void clear() { map.clear(); }
  bool contains(const K &k) const { return map.contains(k); }
  unsigned count(const K &k) const { return map.count(k); }
  std::pair<iterator, bool> insert(const K &k) {
    auto [it, inserted] = map.try_emplace(k);
    return {iterator(it), inserted};
  }
  std::pair<iterator, bool> insert(K &&k) {
    auto [it, inserted] = map.try_emplace(std::move(k));
    return {iterator(it), inserted};
  }
  template <class R> void insert_range(const R &r) {
    for (const auto &x : r)
      insert(x);
  }
  bool erase(const K &k) { return map.erase(k); }
};
template <class V> using StringMap = DenseMap<StringRef, V>;
using StringSet = DenseSet<StringRef>;

// Insertion-ordered set.
template <class T> class SetVector {
  DenseSet<T> set;
  std::vector<T> v;

public:
  bool insert(const T &x) {
    if (!set.insert(x).second)
      return false;
    v.push_back(x);
    return true;
  }
  bool contains(const T &x) const { return set.contains(x); }
  size_t count(const T &x) const { return set.count(x); }
  size_t size() const { return v.size(); }
  bool empty() const { return v.empty(); }
  auto begin() const { return v.begin(); }
  auto end() const { return v.end(); }
  const T &operator[](size_t i) const { return v[i]; }
  const T &back() const { return v.back(); }
};

// Insertion-ordered map.
template <class K, class V> class MapVector {
  DenseMap<K, unsigned> index;
  std::vector<std::pair<K, V>> v;

public:
  V &operator[](const K &k) {
    auto [it, inserted] = index.try_emplace(k, v.size());
    if (inserted)
      v.emplace_back(k, V());
    return v[it->second].second;
  }
  std::pair<typename std::vector<std::pair<K, V>>::iterator, bool>
  try_emplace(const K &k, V val = V()) {
    auto [it, inserted] = index.try_emplace(k, v.size());
    if (inserted)
      v.emplace_back(k, std::move(val));
    return {v.begin() + it->second, inserted};
  }
  auto find(const K &k) {
    auto it = index.find(k);
    return it == index.end() ? v.end() : v.begin() + it->second;
  }
  V lookup(const K &k) const {
    auto it = index.find(k);
    return it == index.end() ? V() : v[it->second].second;
  }
  bool contains(const K &k) const { return index.contains(k); }
  size_t count(const K &k) const { return index.count(k); }
  size_t size() const { return v.size(); }
  bool empty() const { return v.empty(); }
  auto begin() { return v.begin(); }
  auto end() { return v.end(); }
  auto begin() const { return v.begin(); }
  auto end() const { return v.end(); }
  void clear() {
    index.clear();
    v.clear();
  }
  // Keeps the order of the remaining entries. O(n); callers erase rarely.
  void erase(const K &k) {
    if (index.empty())
      return;
    auto it = index.find(k);
    if (it == index.end())
      return;
    unsigned pos = it->second;
    index.erase(it);
    v.erase(v.begin() + pos);
    for (auto &kv : index)
      if (kv.second > pos)
        --kv.second;
  }
};
} // namespace lld::elf

#endif
