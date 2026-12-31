//===- Arena.h - per-thread bump allocation --------------------*- C++ -*-===//

// Each thread bumps a pointer in a chunk of its own mapping: no malloc, one
// mmap per 64 MiB. Nothing is ever freed.
#ifndef LLD_ELF_ARENA_H
#define LLD_ELF_ARENA_H

#include "Support/ADT.h"
#include <new>

#ifdef LLD_ELF_SANITIZE
#include <sanitizer/asan_interface.h>
#endif

namespace lld::elf {
// ASan builds: arena memory is poisoned until alloc() hands it out, so a
// write past an object is a report. Nothing in other builds.
inline void asanPoison(const void *p, size_t n) {
#ifdef LLD_ELF_SANITIZE
  __asan_poison_memory_region(p, n);
#endif
}
inline void asanUnpoison(const void *p, size_t n) {
#ifdef LLD_ELF_SANITIZE
  __asan_unpoison_memory_region(p, n);
#endif
}

constexpr unsigned maxThreads = 256;
// 0 for the main thread, 1..n-1 for pool workers.
extern thread_local unsigned threadIndex;
#ifdef LLD_ELF_ARENA_SHUFFLE
extern uintptr_t arenaSeed;
#endif

struct alignas(64) Arena {
  char *cur = nullptr;
  char *end = nullptr;

  LLVM_ATTRIBUTE_ALWAYS_INLINE void *alloc(size_t size, size_t align) {
#ifdef LLD_ELF_SANITIZE
    // A poisoned gap in front of every object; granules are 8 bytes.
    cur += cur ? 16 : 0;
    align = align < 8 ? 8 : align;
#endif
#ifdef LLD_ELF_ARENA_SHUFFLE
    // A gap of 0-248 bytes that varies by run, so that output depending on
    // pointer order varies too.
    cur +=
        cur ? ((uintptr_t(cur) ^ arenaSeed) * 0x9e3779b97f4a7c15 >> 59) * 8 : 0;
#endif
    char *p = reinterpret_cast<char *>(
        (reinterpret_cast<uintptr_t>(cur) + align - 1) & -align);
    // An arena without a chunk has cur == end == nullptr.
    if (LLVM_UNLIKELY(size_t(end - p) < size || p > end))
      return allocSlow(size, align);
    cur = p + size;
    asanUnpoison(p, size);
    return p;
  }
  void *allocSlow(size_t size, size_t align);

  // Resizes the object [p, p + size) to n bytes in place. False, and nothing
  // changes, if it is not the arena's last object or the chunk lacks room.
  bool resizeLast(void *ptr, size_t size, size_t n) {
    char *p = static_cast<char *>(ptr);
    if (p + size != cur || n > size_t(end - p))
      return false;
#ifdef LLD_ELF_SANITIZE
    // Growth always moves, so that a pointer held across it is a report.
    if (n > size)
      return false;
#endif
    cur = p + n;
    if (n < size)
      asanPoison(p + n, size - n);
    else
      asanUnpoison(p, n);
    return true;
  }
};

extern Arena arenas[maxThreads];

// Maps the first chunks of workers 1..n-1 at once, before they start.
void mapWorkerArenas(unsigned n);

inline Arena &arena() { return arenas[threadIndex]; }

// Uninitialized storage for n objects: write it before reading it.
template <class T> inline T *allocN(size_t n) {
  return static_cast<T *>(arena().alloc(sizeof(T) * n, alignof(T)));
}
// Storage for n objects whose bytes are zero.
template <class T> inline T *callocN(size_t n) {
  T *p = allocN<T>(n);
  memset(static_cast<void *>(p), 0, sizeof(T) * n);
  return p;
}
// Like lld's make<T>(): never destroyed.
template <class T, class... A> inline T *make(A &&...a) {
  return new (arena().alloc(sizeof(T), alignof(T))) T(std::forward<A>(a)...);
}

// Copies a list into the arena.
template <class R> auto saveArray(const R &r) {
  using T = std::remove_cvref_t<decltype(*std::begin(r))>;
  T *p = allocN<T>(std::size(r));
  std::uninitialized_copy(std::begin(r), std::end(r), p);
  return MutableArrayRef<T>(p, std::size(r));
}

// Growable array for workers: storage comes from the thread's arena.
template <class T> struct ArenaVec {
  T *data = nullptr;
  uint32_t size = 0;
  uint32_t capacity = 0;
  // A copy would share the storage; a move empties the source.
  ArenaVec() = default;
  ArenaVec(const ArenaVec &) = delete;
  ArenaVec &operator=(const ArenaVec &) = delete;
  ArenaVec(ArenaVec &&o) { *this = std::move(o); }
  ArenaVec &operator=(ArenaVec &&o) {
    data = std::exchange(o.data, nullptr);
    size = std::exchange(o.size, 0);
    capacity = std::exchange(o.capacity, 0);
    return *this;
  }
  void push_back(T v) {
    if (size == capacity) {
      uint32_t n = capacity ? capacity * 2 : 4;
      if (!data || !arena().resizeLast(data, sizeof(T) * size, sizeof(T) * n)) {
        T *p = allocN<T>(n);
        if (size)
          memcpy(static_cast<void *>(p), data, sizeof(T) * size);
        // ASan builds: a pointer into the old copy is a report.
        asanPoison(data, sizeof(T) * size);
        data = p;
      }
      capacity = n;
    }
    data[size++] = std::move(v);
  }
  T &operator[](size_t i) const { return data[i]; }
  T *begin() const { return data; }
  T *end() const { return data + size; }
  bool empty() const { return size == 0; }
};

// Anonymous 4K-page memory (never huge pages), not yet touched. ASan builds
// poison what follows the size bytes.
void *mmapAnon(size_t size);
void unmapAnon(void *p, size_t size);

// Like llvm::StringSaver: copies and NUL-terminates.
struct StringSaver {
  StringRef save(StringRef s) {
    char *p = static_cast<char *>(arena().alloc(s.size() + 1, 1));
    if (!s.empty())
      memcpy(p, s.data(), s.size());
    p[s.size()] = 0;
    return {p, s.size()};
  }
};
} // namespace lld::elf

#endif
