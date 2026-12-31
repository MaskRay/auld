//===- Parallel.h - chunked parallel-for over a fixed pool -----*- C++ -*-===//
#ifndef LLD_ELF_PARALLEL_H
#define LLD_ELF_PARALLEL_H

#include "Support/Arena.h"
#include <algorithm>
#include <array>
#include <atomic>

namespace lld::elf {
struct Ctx;

namespace detail {
// Calls fn(i) for every i in [begin, end).
struct Job {
  void (*run)(void *ctx, size_t begin, size_t end);
  void *ctx;
  size_t end;
  size_t grain;
  alignas(64) std::atomic<size_t> next;

  template <class F>
  Job(F &fn, size_t begin, size_t end, size_t grain)
      : run([](void *ctx, size_t b, size_t e) {
          F &f = *static_cast<F *>(ctx);
          for (size_t i = b; i != e; ++i)
            f(i);
        }),
        ctx(&fn), end(end), grain(grain), next(begin) {}
};
// Runs one grain of the job below `end` on the calling thread; false if none
// is left.
bool runOne(Job &job, size_t end);
} // namespace detail

// The worker threads and the job they run.
class ThreadPool {
public:
  // Starts n-1 workers. Call once, from the main thread.
  void init(unsigned n);
  unsigned threadCount() const { return numThreads; }
  void runJob(detail::Job &job);
  // runJob in pieces: hand the job to the workers; help finish it and wait.
  void startJob(detail::Job &job);
  void finishJob(detail::Job &job);

private:
  static void *workerMain(void *arg);
  unsigned numThreads = 1;
  // Bumped per job; the workers spin on it, then read curJob.
  alignas(64) std::atomic<uint32_t> seq{0};
  std::atomic<detail::Job *> curJob{nullptr};
  // The number of workers in the job, and openBit while more may join: the
  // owner does not wait for workers that are asleep or late.
  alignas(64) std::atomic<uint32_t> joined{0};
  static constexpr uint32_t openBit = 1u << 31;
};
// ctx.pool; defined in Config.h, where Ctx is complete.
inline ThreadPool &threadPool(Ctx &ctx);

// A hint to the CPU that the caller is spinning.
inline void cpuRelax() {
#if defined(__x86_64__)
  __builtin_ia32_pause();
#elif defined(__aarch64__)
  asm volatile("yield");
#endif
}

// Calls fn(i) for every i in [begin, end); threads claim `grain` indices at a
// time. A nested call runs inline. Results must not depend on the schedule.
template <class F>
void parallelFor(Ctx &ctx, size_t begin, size_t end, F fn, size_t grain = 1) {
  if (begin >= end)
    return;
  ThreadPool &pool = threadPool(ctx);
  if (pool.threadCount() == 1 || end - begin <= grain) {
    for (size_t i = begin; i != end; ++i)
      fn(i);
    return;
  }
  detail::Job job(fn, begin, end, grain);
  pool.runJob(job);
}

// A parallelFor over [0, n) that returns at once: the workers claim indices
// in increasing order. Until join(), the caller's parallelFor runs inline.
template <class F> class AsyncFor {
  ThreadPool &pool;
  F fn;
  detail::Job job;

public:
  AsyncFor(Ctx &ctx, size_t n, F f)
      : pool(threadPool(ctx)), fn(std::move(f)), job(fn, 0, n, 1) {
    pool.startJob(job);
  }
  AsyncFor(const AsyncFor &) = delete;
  // Runs the next unclaimed index on the calling thread if it is below
  // `end`; false if not.
  bool help(size_t end = SIZE_MAX) { return detail::runOne(job, end); }
  // Runs what is left and waits for the workers.
  void join() { pool.finishJob(job); }
};

// Sets a flag that many tasks may set: the load spares them a contended store.
inline void setFlag(std::atomic<bool> &flag) {
  if (!flag.load(std::memory_order_relaxed))
    flag.store(true, std::memory_order_relaxed);
}

// A count that one thread advances while tasks of an AsyncFor wait for it:
// the hand-over of items that a serial pass finishes one by one.
class Progress {
  static constexpr uint32_t closedBit = 1u << 31;
  static constexpr uint32_t numTurns = 32;
  std::atomic<uint32_t> value{0};
  // A waiter for index i sleeps on turns[i % numTurns]: advance wakes only
  // those of the indices it passes.
  alignas(64) std::atomic<uint32_t> turns[numTurns]{};
  void nextTurn(uint32_t i) {
    turns[i % numTurns].fetch_add(1);
    turns[i % numTurns].notify_all();
  }

public:
  // Owner: sets the count; close() says that it will not grow any more.
  void advance(uint32_t n);
  void close();
  // The count now; meaningful to others once the owner has closed.
  uint32_t get() const {
    return value.load(std::memory_order_acquire) & ~closedBit;
  }
  // Waits until the count exceeds i (true) or is closed at i or less (false).
  bool waitFor(uint32_t i);
};

namespace detail {
// Inclusive median.
template <class It, class Cmp> It medianOf3(It start, It end, const Cmp &comp) {
  It mid = start + (std::distance(start, end) / 2);
  return comp(*start, *(end - 1))
             ? (comp(*mid, *(end - 1)) ? (comp(*start, *mid) ? mid : start)
                                       : end - 1)
             : (comp(*mid, *start) ? (comp(*(end - 1), *mid) ? mid : end - 1)
                                   : start);
}

template <class It, class Cmp>
void parallelQuickSort(It start, It end, const Cmp &comp, size_t depth) {
  // Do a sequential sort for small inputs.
  if (std::distance(start, end) < 1024 || depth == 0) {
    std::sort(start, end, comp);
    return;
  }

  // Partition.
  It pivot = medianOf3(start, end, comp);
  // Move Pivot to End.
  std::swap(*(end - 1), *pivot);
  pivot = std::partition(start, end - 1, [&comp, end](decltype(*start) v) {
    return comp(v, *(end - 1));
  });
  // Move Pivot to middle of partition.
  std::swap(*pivot, *(end - 1));

  // Recurse. The halves are independent: lld runs them as two tasks.
  parallelQuickSort(start, pivot, comp, depth - 1);
  parallelQuickSort(pivot + 1, end, comp, depth - 1);
}
} // namespace detail

// The result of llvm::parallelSort with more than one thread (LLVM's
// parallel_quick_sort; with one thread that is std::sort), computed serially.
// For a sort whose comparison has ties that show in the output: lld's order.
template <class It, class Cmp>
void parallelSort(It start, It end, const Cmp &comp) {
  detail::parallelQuickSort(
      start, end, comp,
      63 - __builtin_clzll(uint64_t(std::distance(start, end)) | 1) + 1);
}

// Copies the items of `in` to `out` ordered by bucketOf(item) < numBuckets,
// stably: a counting sort. Returns where each bucket starts, then in.size().
template <size_t numBuckets, class T, class F>
std::array<uint32_t, numBuckets + 1>
parallelCountingSort(Ctx &ctx, ArrayRef<T> in, T *out, F bucketOf) {
  constexpr size_t numSlices = 32;
  auto slice = [&](size_t i) {
    size_t begin = in.size() * i / numSlices;
    return in.slice(begin, in.size() * (i + 1) / numSlices - begin);
  };
  // Per slice and bucket: the number of items, then where the next one goes.
  auto *pos = callocN<std::array<uint32_t, numBuckets>>(numSlices);
  parallelFor(ctx, 0, numSlices, [&](size_t i) {
    for (const T &v : slice(i))
      ++pos[i][bucketOf(v)];
  });
  std::array<uint32_t, numBuckets + 1> starts;
  uint32_t total = 0;
  for (size_t b = 0; b != numBuckets; ++b) {
    starts[b] = total;
    for (size_t i = 0; i != numSlices; ++i)
      total += std::exchange(pos[i][b], total);
  }
  starts[numBuckets] = total;
  parallelFor(ctx, 0, numSlices, [&](size_t i) {
    for (const T &v : slice(i))
      out[pos[i][bucketOf(v)]++] = v;
  });
  return starts;
}

template <class R, class F>
void parallelForEach(Ctx &ctx, R &&r, F fn, size_t grain = 1) {
  auto b = std::begin(r);
  parallelFor(ctx, 0, std::end(r) - b, [&](size_t i) { fn(b[i]); }, grain);
}
} // namespace lld::elf

#endif
