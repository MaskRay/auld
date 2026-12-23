#include "Base.h"
#include <algorithm>
#include <linux/futex.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>
#include <vector>

// Arena

#if defined(BOLD_ASAN) || defined(BOLD_TSAN)
static constexpr size_t arenaSize = size_t(64) << 30;
#else
static constexpr size_t arenaSize = size_t(1) << 40;
#endif
static constexpr size_t chunkSize = 2 << 20; // a huge page: two threads that touch the same new one both clear it
static char *arenaBase;
static atomic<size_t> arenaUsed;
thread_local ArenaChunk arenaChunk;

void arenaInit() {
  arenaBase =
      (char *)mmap(nullptr, arenaSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (arenaBase == MAP_FAILED)
    fatal("cannot reserve memory");
  arenaUsed = -(uintptr_t)arenaBase % chunkSize;
}

static char *carve(size_t size) {
  size_t off = arenaUsed.fetch_add(size, relaxed);
  if (off + size > arenaSize)
    fatal("out of memory");
#ifdef BOLD_ASAN
  __asan_poison_memory_region(arenaBase + off, size);
#endif
  return arenaBase + off;
}

void *arenaSlow(size_t size) {
  if (size > chunkSize / 4) {
    char *p = carve(alignTo(size + 64, chunkSize));
#ifdef BOLD_ASAN
    __asan_unpoison_memory_region(p, size);
#endif
    return p;
  }
  char *p = carve(chunkSize);
  arenaChunk = {p, p + chunkSize};
  return arenaAlloc(size);
}

// Pool

int numThreads = 1;
thread_local int threadId;
static void (*jobFn)(void *);
static void *jobArg;
// Epoch in the high half; whether threads may join the job (bit 31) and how many have in the low half.
static atomic<u64> jobState;
static atomic<u32> numSleeping;
static constexpr u64 joinable = 1u << 31;

static u32 *epochWord() { return (u32 *)&jobState + 1; }

static void *worker(void *id) {
  threadId = int((intptr_t)id);
  u32 seen = 0;
  for (;;) {
    u64 s = jobState.load(acquire);
    for (int spin = 0; u32(s >> 32) == seen; s = jobState.load(acquire)) {
      if (++spin < 4000) {
        _mm_pause();
        continue;
      }
      numSleeping.fetch_add(1);
      syscall(SYS_futex, epochWord(), FUTEX_WAIT_PRIVATE, seen, nullptr, nullptr, 0);
      numSleeping.fetch_sub(1);
      spin = 0;
    }
    seen = u32(s >> 32);
    while (s & joinable && u32(s >> 32) == seen)
      if (jobState.compare_exchange_weak(s, s + 1, acquire, acquire)) {
        jobFn(jobArg);
        jobState.fetch_sub(1, release);
        break;
      }
  }
}

void poolStart(int threads) {
  numThreads = threads;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  for (int i = 1; i < threads; ++i) {
    pthread_t t;
    if (pthread_create(&t, &attr, worker, (void *)(intptr_t)i))
      fatal("cannot create a thread");
  }
}

void poolRun(void (*f)(void *), void *arg) {
  if (numThreads == 1)
    return f(arg);
  jobFn = f;
  jobArg = arg;
  u64 epoch = (jobState.load(relaxed) >> 32) + 1;
  jobState.store(epoch << 32 | joinable);
  if (numSleeping.load())
    syscall(SYS_futex, epochWord(), FUTEX_WAKE_PRIVATE, INT32_MAX, nullptr, nullptr, 0);
  f(arg);
  jobState.fetch_and(~joinable, relaxed);
  spinUntil([] { return !u32(jobState.load(acquire)); });
}

// Diagnostics

bool colorDiagnostics;
void (*cleanupOnError)();
static Mutex diagMutex;
static std::vector<std::pair<u64, string>> diags;
static atomic<bool> dying;

static void print(const char *color, const char *kind, const string &msg) {
  string s = string("bold: ") + (colorDiagnostics ? color : "") + kind + ": " + (colorDiagnostics ? "\033[0m" : "") +
             msg + "\n";
  fwrite(s.data(), 1, s.size(), stderr);
}

[[noreturn]] static void quit() {
  if (cleanupOnError)
    cleanupOnError();
  fflush(stdout);
  _exit(1);
}

void fatal(const string &msg) {
  if (dying.exchange(true))
    for (;;)
      pause();
  print("\033[0;31m", "error", msg);
  quit();
}
void unsupported(const string &what) { fatal(what + " is not supported yet"); }
void warn(const string &msg) { print("\033[0;35m", "warning", msg); }

void diag(u64 key, const string &msg) {
  diagMutex.lock();
  diags.emplace_back(key, msg);
  diagMutex.unlock();
}

void checkErrors() {
  if (diags.empty())
    return;
  std::sort(diags.begin(), diags.end());
  size_t n = 0;
  for (auto &[key, msg] : diags) {
    print("\033[0;31m", "error", msg);
    if (++n == 20 && diags.size() > 20) {
      print("\033[0;31m", "error", "too many errors emitted, stopping now");
      break;
    }
  }
  quit();
}

string hex(u64 v) {
  char buf[20];
  snprintf(buf, sizeof buf, "0x%lx", v);
  return buf;
}
