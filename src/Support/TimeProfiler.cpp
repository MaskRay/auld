//===- TimeProfiler.cpp ---------------------------------------------------===//

#include "Support/TimeProfiler.h"
#include "ErrorHandler.h"
#include "Support/Arena.h"
#include "Support/DataExtractor.h"
#include "Support/File.h"
#include "Support/Platform.h"
#include <cinttypes>
#include <ctime>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <zstd.h>

using namespace lld;
using namespace lld::elf;

bool elf::timeTraceProfilerOn;

namespace {
// An open or completed time section; times are CLOCK_MONOTONIC nanoseconds.
struct TimeTraceProfilerEntry {
  uint64_t start;
  uint64_t end;
  StringRef name;
  StringRef detail;
  // No enclosing open entry had this name: it counts in "Total <name>".
  bool topmost;

  // Cast the time points, not the duration, to microseconds: an inner scope
  // then never overruns its outer scope.
  uint64_t getFlameGraphStartUs(uint64_t startTime) const {
    return start / 1000 - startTime / 1000;
  }
  uint64_t getFlameGraphDurUs() const { return end / 1000 - start / 1000; }
};

// One thread's events. Only that thread touches it until the trace is written.
struct ThreadProfiler {
  ArenaVec<TimeTraceProfilerEntry> stack;
  ArenaVec<TimeTraceProfilerEntry> entries;
  uint64_t tid;
  StringRef threadName;
};

struct TimeTraceProfiler {
  // System clock microseconds, and the profiling clock, when tracing began.
  uint64_t beginningOfTime;
  uint64_t startTime;
  StringRef procName;
  int pid;
  unsigned timeTraceGranularity;
  // Indexed by threadIndex; a thread creates its entry at its first event.
  ThreadProfiler *threads[maxThreads];
  // The threads of timeTraceProfilerAddEvent that are none of `threads`.
  ArenaVec<ThreadProfiler *> others;
};

TimeTraceProfiler profiler;

uint64_t now(clockid_t clock) {
  timespec ts;
  clock_gettime(clock, &ts);
  return uint64_t(ts.tv_sec) * 1000000000 + ts.tv_nsec;
}

ThreadProfiler &getThreadProfiler() {
  ThreadProfiler *&tp = profiler.threads[threadIndex];
  if (LLVM_UNLIKELY(!tp)) {
    tp = make<ThreadProfiler>();
    tp->tid = threadId();
    char name[64] = "";
    pthread_getname_np(pthread_self(), name, sizeof(name));
    tp->threadName = StringSaver().save(name);
  }
  return *tp;
}

// llvm::json's string quoting. Bytes above 0x7f pass through unchecked.
void quote(std::string &os, StringRef s) {
  os += '"';
  for (unsigned char c : s) {
    if (c == 0x22 || c == 0x5C)
      os += '\\';
    if (c >= 0x20) {
      os += c;
      continue;
    }
    os += '\\';
    switch (c) {
    case '\t':
      os += 't';
      break;
    case '\n':
      os += 'n';
      break;
    case '\r':
      os += 'r';
      break;
    default:
      os += "u00";
      os += "0123456789abcdef"[c >> 4];
      os += "0123456789abcdef"[c & 15];
      break;
    }
  }
  os += '"';
}
} // namespace

void elf::timeTraceProfilerInitialize(unsigned timeTraceGranularity,
                                      StringRef procName) {
  profiler = {};
  profiler.beginningOfTime = now(CLOCK_REALTIME) / 1000;
  profiler.startTime = now(CLOCK_MONOTONIC);
  // llvm::sys::path::filename.
  profiler.procName =
      StringSaver().save(procName.substr(procName.rfind('/') + 1));
  profiler.pid = getpid();
  profiler.timeTraceGranularity = timeTraceGranularity;
  getThreadProfiler();
  timeTraceProfilerOn = true;
}

void elf::timeTraceProfilerCleanup() { timeTraceProfilerOn = false; }

void elf::timeTraceProfilerBegin(StringRef name, StringRef detail) {
  ThreadProfiler &tp = getThreadProfiler();
  StringSaver saver;
  TimeTraceProfilerEntry e{0, 0, saver.save(name),
                           detail.empty() ? StringRef() : saver.save(detail),
                           true};
  for (const TimeTraceProfilerEntry &open : tp.stack)
    if (open.name == name)
      e.topmost = false;
  e.start = now(CLOCK_MONOTONIC);
  tp.stack.push_back(e);
}

void elf::timeTraceProfilerEnd() {
  uint64_t end = now(CLOCK_MONOTONIC);
  ThreadProfiler &tp = *profiler.threads[threadIndex];
  TimeTraceProfilerEntry &e = tp.stack[--tp.stack.size];
  e.end = end;
  tp.entries.push_back(e);
}

void elf::timeTraceProfilerAddEvent(uint64_t tid, uint64_t start, uint64_t end,
                                    StringRef name, StringRef detail,
                                    bool topmost) {
  ThreadProfiler *tp = nullptr;
  for (ThreadProfiler *t : profiler.threads)
    if (t && t->tid == tid)
      tp = t;
  for (ThreadProfiler *t : profiler.others)
    if (t->tid == tid)
      tp = t;
  if (!tp) {
    tp = make<ThreadProfiler>();
    tp->tid = tid;
    profiler.others.push_back(tp);
  }
  StringSaver saver;
  tp->entries.push_back({start, end, saver.save(name),
                         detail.empty() ? StringRef() : saver.save(detail),
                         topmost});
}

void elf::timeTraceProfilerWrite(std::string &os) {
  const ThreadProfiler &main = *profiler.threads[0];
  // The compact form of llvm::json::OStream.
  os += "{\"traceEvents\":[";
  auto separate = [&] {
    if (os.back() == '}')
      os += ',';
  };

  // Emit all events for the main flame graph, and add up the totals by name
  // over all threads.
  struct CountAndDuration {
    uint64_t count = 0, duration = 0;
  };
  DenseMap<StringRef, CountAndDuration> allCountAndTotalPerName;
  uint64_t maxTid = main.tid;
  SmallVector<const ThreadProfiler *, 0> all;
  for (const ThreadProfiler *tp : profiler.threads)
    if (tp)
      all.push_back(tp);
  for (const ThreadProfiler *tp : profiler.others)
    all.push_back(tp);
  for (const ThreadProfiler *tp : all) {
    maxTid = std::max(maxTid, tp->tid);
    for (const TimeTraceProfilerEntry &e : tp->entries) {
      if (e.topmost) {
        CountAndDuration &total = allCountAndTotalPerName[e.name];
        ++total.count;
        total.duration += e.end - e.start;
      }
      // Only include sections longer or equal to timeTraceGranularity.
      if ((e.end - e.start) / 1000 < profiler.timeTraceGranularity)
        continue;
      separate();
      os += format("{\"pid\":%d,\"tid\":%" PRIu64 ",\"ts\":%" PRIu64
                   ",\"ph\":\"X\",\"dur\":%" PRIu64 ",\"name\":",
                   profiler.pid, tp->tid,
                   e.getFlameGraphStartUs(profiler.startTime),
                   e.getFlameGraphDurUs());
      quote(os, e.name);
      if (!e.detail.empty()) {
        os += ",\"args\":{\"detail\":";
        quote(os, e.detail);
        os += '}';
      }
      os += '}';
    }
  }

  // Report the totals as events on threads of their own, longest first.
  std::vector<std::pair<StringRef, CountAndDuration>> sortedTotals(
      allCountAndTotalPerName.begin(), allCountAndTotalPerName.end());
  std::sort(sortedTotals.begin(), sortedTotals.end(),
            [](const auto &a, const auto &b) {
              if (a.second.duration != b.second.duration)
                return a.second.duration > b.second.duration;
              return a.first < b.first;
            });
  uint64_t totalTid = maxTid + 1;
  for (const auto &[name, total] : sortedTotals) {
    uint64_t durUs = total.duration / 1000;
    separate();
    os += format("{\"pid\":%d,\"tid\":%" PRIu64
                 ",\"ph\":\"X\",\"ts\":0,\"dur\":%" PRIu64 ",\"name\":",
                 profiler.pid, totalTid++, durUs);
    quote(os, "Total " + name.str());
    os += format(",\"args\":{\"count\":%" PRIu64 ",\"avg ms\":%" PRIu64 "}}",
                 total.count, durUs / total.count / 1000);
  }

  auto writeMetadataEvent = [&](const char *name, uint64_t tid, StringRef arg) {
    separate();
    os += format("{\"cat\":\"\",\"pid\":%d,\"tid\":%" PRIu64
                 ",\"ts\":0,\"ph\":\"M\",\"name\":\"%s\",\"args\":{\"name\":",
                 profiler.pid, tid, name);
    quote(os, arg);
    os += "}}";
  };
  writeMetadataEvent("process_name", main.tid, profiler.procName);
  for (const ThreadProfiler *tp : all)
    writeMetadataEvent("thread_name", tp->tid, tp->threadName);
  // The absolute time tracing began at, to combine the traces of processes.
  os += format("],\"beginningOfTime\":%" PRIu64 "}", profiler.beginningOfTime);
}

std::string elf::timeTraceProfilerWrite(StringRef preferredFileName,
                                        StringRef fallbackFileName) {
  std::string path = preferredFileName.str();
  if (path.empty())
    path = (fallbackFileName == "-" ? "out" : fallbackFileName.str()) +
           ".time-trace.json";

  std::string os;
  timeTraceProfilerWrite(os);
  // inferTimeTraceCompressionFromPath; 5 is LLVM's default zstd level.
  StringRef filename = StringRef(path).substr(path.rfind('/') + 1);
  size_t dot = filename.rfind('.');
  StringRef ext = dot == StringRef::npos ? "" : filename.substr(dot);
  if (ext.equals_insensitive(".zst") || ext.equals_insensitive(".zstd")) {
    std::string compressed(ZSTD_compressBound(os.size()), 0);
    size_t n = ZSTD_compress(compressed.data(), compressed.size(), os.data(),
                             os.size(), 5);
    if (ZSTD_isError(n))
      return ZSTD_getErrorName(n);
    compressed.resize(n);
    os = std::move(compressed);
  }

  int fd = path == "-" ? STDOUT_FILENO
                       : openFile(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC);
  if (fd < 0)
    return "Could not open " + path;
  writeAllOrExit(fd, os);
  if (fd != STDOUT_FILENO)
    close(fd);
  return "";
}
