// Types, arena, thread pool, diagnostics.
#pragma once
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <emmintrin.h>
#include <new>
#include <sched.h>
#include <string>
#include <string_view>
#include <type_traits>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define BOLD_ASAN 1
#include <sanitizer/asan_interface.h>
#endif
#if __has_feature(thread_sanitizer)
#define BOLD_TSAN 1
#endif
#endif

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;
using i64 = int64_t;
using std::atomic;
using std::string;
using std::string_view;

constexpr auto relaxed = std::memory_order_relaxed;
constexpr auto acquire = std::memory_order_acquire;
constexpr auto release = std::memory_order_release;

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

template <class T> T read(const void *p) {
  T v;
  memcpy(&v, p, sizeof v);
  return v;
}
template <class T> void write(void *p, std::type_identity_t<T> v) { memcpy(p, &v, sizeof v); }
inline u64 alignTo(u64 v, u64 a) { return (v + a - 1) & -a; }
inline u64 divCeil(u64 v, u64 d) { return (v + d - 1) / d; }
inline void prefetch(const void *p) { _mm_prefetch((const char *)p, _MM_HINT_T0); }

// ELF structures as they are in a file: unaligned.
struct [[gnu::packed]] Ehdr {
  u8 ident[16];
  u16 type, machine;
  u32 version;
  u64 entry, phoff, shoff;
  u32 flags;
  u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct [[gnu::packed]] Shdr {
  u32 name, type;
  u64 flags, addr, offset, size;
  u32 link, info;
  u64 addralign, entsize;
};
struct [[gnu::packed]] Phdr {
  u32 type, flags;
  u64 offset, vaddr, paddr, filesz, memsz, align;
};
struct [[gnu::packed]] ElfSym {
  u32 name;
  u8 info, other;
  u16 shndx;
  u64 value, size;
  u8 type() const { return info & 15; }
  u8 binding() const { return info >> 4; }
};
struct [[gnu::packed]] Rela {
  u64 offset;
  u32 type, sym;
  i64 addend;
};
static_assert(sizeof(Ehdr) == 64 && sizeof(Shdr) == 64 && sizeof(Phdr) == 56 && sizeof(ElfSym) == 24 &&
              sizeof(Rela) == 24);

// Memory is never freed and starts out as zeros.
void arenaInit();
void *arenaSlow(size_t size);
struct ArenaChunk {
  char *p, *end;
};
extern thread_local ArenaChunk arenaChunk;

inline void *arenaAlloc(size_t size) {
  size = alignTo(size, 8);
#ifdef BOLD_ASAN
  constexpr size_t gap = 16;
#else
  constexpr size_t gap = 0;
#endif
  ArenaChunk &c = arenaChunk;
  if (unlikely(size + gap > size_t(c.end - c.p)))
    return arenaSlow(size);
  void *p = c.p;
  c.p += size + gap;
#ifdef BOLD_ASAN
  __asan_unpoison_memory_region(p, size);
#endif
  return p;
}
template <class T> T *alloc(size_t n = 1) {
  static_assert(alignof(T) <= 8 && std::is_trivially_destructible_v<T>);
  return (T *)arenaAlloc(n * sizeof(T));
}
// An array of untouched zero pages, sized by a bound rather than by its use.
template <class T> T *allocBound(size_t n) { return (T *)arenaSlow(alignTo(n * sizeof(T), 4096)); }
inline string_view save(string_view s) {
  char *p = alloc<char>(s.size() + 1);
  memcpy(p, s.data(), s.size());
  return {p, s.size()};
}

template <class T> struct Vec {
  T *p = nullptr;
  u32 n = 0, cap = 0;
  void reserve(u32 c) {
    if (c <= cap)
      return;
    T *q = alloc<T>(c);
    if (n)
      memcpy((void *)q, p, n * sizeof(T));
    p = q;
    cap = c;
  }
  void push(const T &v) {
    if (unlikely(n == cap))
      reserve(cap ? cap * 2 : 16);
    p[n++] = v;
  }
  T *begin() const { return p; }
  T *end() const { return p + n; }
  T &operator[](size_t i) const { return p[i]; }
  T &back() const { return p[n - 1]; }
  T pop() { return p[--n]; }
};

// Thread 0 is the main thread; the pool has numThreads - 1 workers.
constexpr int maxThreads = 256;
extern int numThreads;
extern thread_local int threadId;
void poolStart(int threads);
// Runs f(arg) on the main thread and on every worker that shows up before the main thread is done with it.
void poolRun(void (*f)(void *), void *arg);

template <class F> void parallelRun(F &&f) {
  poolRun([](void *a) { (*(std::remove_reference_t<F> *)a)(); }, &f);
}
template <class F> void parallelFor(size_t n, F &&f, size_t grain = 1) {
  if (numThreads == 1 || n <= grain) {
    for (size_t i = 0; i < n; ++i)
      f(i);
    return;
  }
  atomic<size_t> next{0};
  parallelRun([&] {
    for (size_t i; (i = next.fetch_add(grain, relaxed)) < n;)
      for (size_t e = i + grain < n ? i + grain : n; i < e; ++i)
        f(i);
  });
}
template <class T> struct alignas(64) PerThread {
  struct alignas(64) Slot {
    T v{};
  } slots[maxThreads];
  T &operator*() { return slots[threadId].v; }
  template <class F> void each(F &&f) {
    for (int i = 0; i < numThreads; ++i)
      f(slots[i].v);
  }
};

// Waits for another thread, which may not be running if there are more threads than CPUs.
template <class F> void spinUntil(F &&done) {
  for (u32 n = 0; !done(); ++n)
    if (n < 2000)
      _mm_pause();
    else
      sched_yield();
}

struct Mutex {
  atomic<u32> v{0};
  void lock() {
    while (v.exchange(1, acquire))
      spinUntil([&] { return !v.load(relaxed); });
  }
  void unlock() { v.store(0, release); }
};

// Diagnostics. fatal() ends the link. diag() collects errors of parallel loops, which checkErrors() prints in the order
// of their keys.
extern bool colorDiagnostics;
extern void (*cleanupOnError)();
[[noreturn]] void fatal(const string &msg);
[[noreturn]] void unsupported(const string &what);
void warn(const string &msg);
void diag(u64 key, const string &msg);
void checkErrors();
string hex(u64 v);
inline string str(string_view s) { return string(s); }
