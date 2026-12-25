#include "Support/Parallel.h"
#include "Support/Platform.h"
#include <bit>
#include <pthread.h>

using namespace lld;
using namespace lld::elf;

static thread_local bool inJob = false;

static void work(detail::Job &job) {
  for (;;) {
    size_t b = job.next.fetch_add(job.grain, std::memory_order_relaxed);
    if (b >= job.end)
      return;
    size_t e = b + job.grain;
    job.run(job.ctx, b, e < job.end ? e : job.end);
  }
}

namespace {
struct WorkerArg {
  ThreadPool *pool;
  unsigned index;
};
} // namespace

void *ThreadPool::workerMain(void *arg) {
  auto [pool, index] = *static_cast<WorkerArg *>(arg);
  std::atomic<uint32_t> &seq = pool->seq, &joined = pool->joined;
  threadIndex = index;
  inJob = true;
  uint32_t last = 0;
  for (;;) {
    uint32_t s;
    // Spin briefly: consecutive phases then start without a futex wake-up.
    for (unsigned spin = 0;; ++spin) {
      s = seq.load(std::memory_order_acquire);
      if (s != last)
        break;
      if (spin < 2000)
        cpuRelax();
      else
        waitOnAddress(seq, last);
    }
    last = s;
    // Too late for a closed job: its owner has returned. If the next job is
    // open already, join that one.
    uint32_t n = joined.load(std::memory_order_relaxed);
    while ((n & openBit) &&
           !joined.compare_exchange_weak(n, n + 1, std::memory_order_acquire,
                                         std::memory_order_relaxed))
      ;
    if (!(n & openBit))
      continue;
    work(*pool->curJob.load(std::memory_order_relaxed));
    if (joined.fetch_sub(1, std::memory_order_release) == 1)
      wakeAllOnAddress(joined);
  }
  return nullptr;
}

void ThreadPool::init(unsigned n) {
  if (n == 0)
    n = 1;
  if (n > maxThreads)
    n = maxThreads;
  mapWorkerArenas(n);
  auto *args = allocN<WorkerArg>(n);
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr, size_t(8) << 20);
  unsigned started = 1;
  for (unsigned i = 1; i < n; ++i) {
    pthread_t t;
    args[started] = {this, started};
    if (pthread_create(&t, &attr, workerMain, &args[started]) != 0)
      break;
    ++started;
  }
  pthread_attr_destroy(&attr);
  numThreads = started;
}

// A waiter for index i sleeps with mask bit i % 32: on Linux advance wakes
// only the waiters of the indices it passes, not every sleeping worker.
static uint32_t slotBits(uint32_t from, uint32_t to) {
  return to - from >= 32 ? ~0u : std::rotl((1u << (to - from)) - 1, from);
}

// The store and the load of the sleeper count must not be reordered (a
// waiter does the two in the other order): both are seq_cst.
void Progress::advance(uint32_t n) {
  uint32_t old = value.load(std::memory_order_relaxed);
  value.store(n | (old & closedBit));
  if (sleepers.load() != 0 && n != (old & ~closedBit))
    wakeAllOnAddress(value, slotBits(old & ~closedBit, n));
}

void Progress::close() {
  value.fetch_or(closedBit);
  if (sleepers.load() != 0)
    wakeAllOnAddress(value);
}

bool Progress::waitFor(uint32_t i) {
  for (unsigned spin = 0;; ++spin) {
    uint32_t v = value.load();
    if ((v & ~closedBit) > i)
      return true;
    if (v & closedBit)
      return false;
    if (spin < 2000) {
      cpuRelax();
      continue;
    }
    sleepers.fetch_add(1);
    waitOnAddress(value, v, 1u << (i & 31));
    sleepers.fetch_sub(1);
  }
}

void ThreadPool::runJob(detail::Job &job) {
  if (inJob) {
    job.run(job.ctx, job.next.load(std::memory_order_relaxed), job.end);
    return;
  }
  startJob(job);
  finishJob(job);
}

void ThreadPool::startJob(detail::Job &job) {
  inJob = true;
  curJob.store(&job, std::memory_order_relaxed);
  joined.store(openBit, std::memory_order_release);
  seq.fetch_add(1, std::memory_order_release);
  wakeAllOnAddress(seq);
}

bool detail::runOne(Job &job, size_t end) {
  end = std::min(end, job.end);
  size_t b = job.next.load(std::memory_order_relaxed);
  do {
    if (b >= end)
      return false;
  } while (!job.next.compare_exchange_weak(b, b + job.grain,
                                           std::memory_order_relaxed));
  size_t e = b + job.grain;
  job.run(job.ctx, b, e < job.end ? e : job.end);
  return true;
}

void ThreadPool::finishJob(detail::Job &job) {
  work(job);
  joined.fetch_and(~openBit, std::memory_order_relaxed);
  for (unsigned spin = 0;; ++spin) {
    uint32_t n = joined.load(std::memory_order_acquire);
    if (n == 0)
      break;
    if (spin < 2000)
      cpuRelax();
    else
      waitOnAddress(joined, n);
  }
  inJob = false;
}
