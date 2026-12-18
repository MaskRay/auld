#include "Support/Arena.h"
#include <cstdio>
#include <cstdlib>
#ifdef _WIN32
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#endif
#ifdef LLD_ELF_ARENA_SHUFFLE
#include <random>
#endif

// A report aborts: exit status 1 would pass for a link that reports an error.
#ifdef LLD_ELF_SANITIZE
// Nothing is ever freed, by design: leak checking would report everything.
// Writer's handlers for fatal signals must not replace ASan's.
extern "C" const char *__asan_default_options() {
  return "detect_leaks=0:abort_on_error=1:handle_segv=2:handle_sigbus=2";
}
extern "C" const char *__ubsan_default_options() {
  return "print_stacktrace=1:abort_on_error=1";
}
#endif
#ifdef LLD_ELF_TSAN
extern "C" const char *__tsan_default_options() {
  return "halt_on_error=1:abort_on_error=1:atexit_sleep_ms=20";
}
#endif

using namespace lld;
using namespace lld::elf;

thread_local unsigned elf::threadIndex = 0;
Arena elf::arenas[maxThreads];
#ifdef LLD_ELF_ARENA_SHUFFLE
uintptr_t elf::arenaSeed = std::random_device{}();
#endif

// A thread maps this much at a time; a larger request gets its own mapping.
constexpr size_t chunkSize = size_t(64) << 20;

#ifdef _WIN32
static void *mmapPages(size_t size) {
  return VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

void elf::unmapAnon(void *p, size_t) { VirtualFree(p, 0, MEM_RELEASE); }
#else
static void *mmapPages(size_t size) {
  void *p = mmap(nullptr, size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (p == MAP_FAILED)
    return nullptr;
#ifdef __linux__
  // Huge pages make sparsely touched arenas much slower (THP may be "always").
  madvise(p, size, MADV_NOHUGEPAGE);
#endif
  return p;
}

void elf::unmapAnon(void *p, size_t size) { munmap(p, size); }
#endif

void *elf::mmapAnon(size_t size) {
#ifdef LLD_ELF_SANITIZE
  // One more page, so that the bytes after the block are always poisoned.
  char *p = static_cast<char *>(mmapPages(size + 4096));
  if (p)
    asanPoison(p + size, ((size + 4095) & ~size_t(4095)) + 4096 - size);
  return p;
#endif
  return mmapPages(size);
}

// Maps n bytes (a multiple of the page size) for an arena.
static char *carve(size_t n) {
  char *p = static_cast<char *>(mmapPages(n));
  if (LLVM_UNLIKELY(!p)) {
    fprintf(stderr, "auld: out of memory\n");
    _Exit(1);
  }
  asanPoison(p, n);
  return p;
}

void elf::mapWorkerArenas(unsigned n) {
  // 4 MiB is all most workers of a small link use. If this fails, workers map
  // their first chunk themselves.
  constexpr size_t size = size_t(4) << 20;
  char *p = n > 1 ? static_cast<char *>(mmapPages((n - 1) * size)) : nullptr;
  if (!p)
    return;
  asanPoison(p, (n - 1) * size);
  for (unsigned i = 1; i != n; ++i, p += size) {
    arenas[i].cur = p;
    arenas[i].end = p + size;
  }
}

void *Arena::allocSlow(size_t size, size_t align) {
  if (size + align > chunkSize / 8) {
    char *p = carve((size + align + 4095) & ~size_t(4095));
    p = reinterpret_cast<char *>((reinterpret_cast<uintptr_t>(p) + align - 1) &
                                 -align);
    asanUnpoison(p, size);
    return p;
  }
  cur = carve(chunkSize);
  end = cur + chunkSize;
  return alloc(size, align);
}
